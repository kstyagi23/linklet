use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::reconcile::{DurableState, recover_restart_state};
use crate::{NodeError, Result};

#[cfg(windows)]
#[path = "store_windows.rs"]
mod windows;

pub trait StateStore {
    fn load(&self) -> Result<Option<DurableState>>;
    fn save(&self, state: &DurableState) -> Result;
    fn begin_apply(&self, previous_safe: &DurableState) -> Result;
    fn finish_apply(&self) -> Result;
    fn key(&self, vpn_id: &str) -> Result<Option<Zeroizing<String>>>;
    fn save_key(&self, vpn_id: &str, key: &str) -> Result;
    fn stage_config(&self, configuration: &str) -> Result<ProtectedConfig>;
}

pub struct ProtectedConfig {
    pub path: PathBuf,
    pub remove_on_drop: bool,
}

impl Drop for ProtectedConfig {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Clone)]
pub struct ProtectedStore {
    root: PathBuf,
    _lock: Arc<File>,
}

/// One root-protected lock for the host's enforcement namespace, not each worker directory.
pub fn lock_enforcement_namespace() -> Result<ProtectedStore> {
    crate::require_linux()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let namespace = fs::metadata("/proc/self/ns/net").map_err(|_| NodeError::Storage)?;
        let path = PathBuf::from("/run/linklet-node-enforcement").join(format!(
            "net-{:x}-{:x}",
            namespace.dev(),
            namespace.ino()
        ));
        ProtectedStore::open(&path)
    }
    #[cfg(not(target_os = "linux"))]
    Err(NodeError::UnsupportedPlatform)
}

impl ProtectedStore {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            return Err(NodeError::ProtectedStorageUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            if !path.is_absolute() {
                return Err(NodeError::InvalidConfiguration);
            }
            if !path.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)
                    .map_err(|_| NodeError::Storage)?;
            }
            check_private(path, true)?;
            let root = fs::canonicalize(path).map_err(|_| NodeError::Storage)?;
            // Refuse a symlink in the configured path, not just a symlink at the leaf.
            if root != path {
                return Err(NodeError::InvalidConfiguration);
            }
            let lock_path = root.join("worker.lock");
            if lock_path.exists() {
                check_private(&lock_path, false)?;
            }
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .map_err(|_| NodeError::Storage)?;
            use std::os::fd::AsRawFd;
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(NodeError::Storage);
            }
            Ok(Self {
                root,
                _lock: Arc::new(lock),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            if !path.is_absolute() {
                return Err(NodeError::InvalidConfiguration);
            }
            windows::create_private_directory(path)?;
            check_private(path, true)?;
            let root = fs::canonicalize(path).map_err(|_| NodeError::Storage)?;
            let lock_path = root.join("worker.lock");
            if lock_path.exists() {
                check_private(&lock_path, false)?;
            }
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(lock_path)
                .map_err(|_| NodeError::Storage)?;
            Ok(Self {
                root,
                _lock: Arc::new(lock),
            })
        }
    }

    pub fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        match self.read_private(name)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| NodeError::InvalidRestartState),
            None => Ok(None),
        }
    }

    pub fn write_json<T: Serialize>(&self, name: &str, value: &T) -> Result {
        let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| NodeError::Storage)?);
        self.write_private(name, &bytes)
    }

    pub fn read_private(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.file(name)?;
        if !path.exists() {
            if fs::symlink_metadata(&path).is_ok() {
                return Err(NodeError::Storage);
            }
            return Ok(None);
        }
        check_private(&path, false)?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let mut file = options.open(path).map_err(|_| NodeError::Storage)?;
        if file.metadata().map_err(|_| NodeError::Storage)?.len() > 4 * 1024 * 1024 {
            return Err(NodeError::Storage);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        file.read_to_end(&mut bytes)
            .map_err(|_| NodeError::Storage)?;
        #[cfg(windows)]
        return windows::unprotect(&bytes).map(Some);
        #[cfg(not(windows))]
        Ok(Some(bytes))
    }

    pub fn write_private(&self, name: &str, bytes: &[u8]) -> Result {
        #[cfg(windows)]
        let protected = windows::protect(bytes)?;
        #[cfg(windows)]
        let bytes = protected.as_slice();
        let path = self.file(name)?;
        if fs::symlink_metadata(&path).is_ok() {
            check_private(&path, false)?;
        }
        let temp = self.root.join(format!("atomic-{}.tmp", Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let result = (|| {
            let mut file = options.open(&temp).map_err(|_| NodeError::Storage)?;
            file.write_all(bytes).map_err(|_| NodeError::Storage)?;
            file.sync_all().map_err(|_| NodeError::Storage)?;
            #[cfg(windows)]
            windows::replace(&temp, &path)?;
            #[cfg(not(windows))]
            {
                fs::rename(&temp, &path).map_err(|_| NodeError::Storage)?;
                File::open(&self.root)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|_| NodeError::Storage)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }

    pub fn remove(&self, name: &str) -> Result {
        let path = self.file(name)?;
        if !path.exists() {
            return Ok(());
        }
        check_private(&path, false)?;
        fs::remove_file(path).map_err(|_| NodeError::Storage)?;
        #[cfg(windows)]
        return Ok(());
        #[cfg(not(windows))]
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| NodeError::Storage)
    }

    fn file(&self, name: &str) -> Result<PathBuf> {
        check_private(&self.root, true)?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return Err(NodeError::InvalidConfiguration);
        }
        Ok(self.root.join(name))
    }
}

fn check_private(path: &Path, directory: bool) -> Result {
    let metadata = fs::symlink_metadata(path).map_err(|_| NodeError::Storage)?;
    if metadata.file_type().is_symlink()
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(NodeError::Storage);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || (!directory && metadata.nlink() != 1)
        {
            return Err(NodeError::Storage);
        }
    }
    #[cfg(windows)]
    windows::check_private(path, directory)?;
    #[cfg(not(any(unix, windows)))]
    return Err(NodeError::ProtectedStorageUnavailable);
    #[allow(unreachable_code)]
    Ok(())
}

impl StateStore for ProtectedStore {
    fn load(&self) -> Result<Option<DurableState>> {
        recover_restart_state(
            self.read_json("desired-state.json")?,
            self.read_json("apply-journal.json")?,
        )
    }
    fn save(&self, state: &DurableState) -> Result {
        self.write_json("desired-state.json", state)
    }
    fn begin_apply(&self, previous_safe: &DurableState) -> Result {
        self.write_json("apply-journal.json", previous_safe)
    }
    fn finish_apply(&self) -> Result {
        self.remove("apply-journal.json")
    }
    fn key(&self, vpn_id: &str) -> Result<Option<Zeroizing<String>>> {
        linklet_core::validate_id(vpn_id)?;
        self.read_private(&format!("vpn-{vpn_id}.key"))?
            .map(|bytes| {
                String::from_utf8(bytes.to_vec())
                    .map(Zeroizing::new)
                    .map_err(|_| NodeError::Storage)
            })
            .transpose()
    }
    fn save_key(&self, vpn_id: &str, key: &str) -> Result {
        linklet_core::validate_id(vpn_id)?;
        self.write_private(&format!("vpn-{vpn_id}.key"), key.as_bytes())
    }
    fn stage_config(&self, configuration: &str) -> Result<ProtectedConfig> {
        let name = format!("sync-{}.conf", Uuid::new_v4());
        self.write_private(&name, configuration.as_bytes())?;
        Ok(ProtectedConfig {
            path: self.file(&name)?,
            remove_on_drop: true,
        })
    }
}
