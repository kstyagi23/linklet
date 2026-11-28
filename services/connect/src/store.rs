use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

use fs2::FileExt;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{ConnectError, Result, model::SecretString};

const MAX_STORED_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentity {
    pub device_id: Option<String>,
    pub public_key: String,
    pub name: String,
    pub platform: String,
    pub client_tunnel_address: Option<String>,
    pub highest_revision: u64,
    pub semantic_hash: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredSession {
    pub access_token: SecretString,
    pub refresh_token: SecretString,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

pub struct ProtectedStore {
    private_dir: PathBuf,
    token_file: PathBuf,
    owner: String,
    service_owner: String,
    _lock: File,
}

impl ProtectedStore {
    pub fn open(
        state_dir: PathBuf,
        token_file: PathBuf,
        owner: Option<String>,
        production: bool,
    ) -> Result<Self> {
        if !state_dir.is_absolute() || !token_file.is_absolute() {
            return Err(ConnectError::new("configuration_invalid"));
        }
        let dedicated = |path: &Path| {
            path.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
                >= 2
        };
        if !dedicated(&state_dir) || token_file.parent().is_none_or(|p| !dedicated(p)) {
            return Err(ConnectError::new("configuration_invalid"));
        }
        reject_links(&state_dir)?;
        reject_links(&token_file)?;
        let service_owner = current_principal()?;
        if production && !is_privileged_service(&service_owner) {
            return Err(ConnectError::new("unsafe_permissions"));
        }
        let owner = owner.unwrap_or_else(|| service_owner.clone());
        validate_principal(&owner)?;
        if production && token_file.starts_with(&state_dir) {
            return Err(ConnectError::new("configuration_invalid"));
        }
        if production || is_privileged_service(&service_owner) {
            let existing_parent = state_dir
                .ancestors()
                .find(|p| p.exists())
                .ok_or_else(|| ConnectError::new("unsafe_permissions"))?;
            validate_service_directory(existing_parent, &service_owner, !production)?;
            let parent = token_file
                .parent()
                .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
            let existing = parent
                .ancestors()
                .find(|p| p.exists())
                .ok_or_else(|| ConnectError::new("unsafe_permissions"))?;
            validate_service_directory(existing, &service_owner, !production)?;
        }
        create_directory(&state_dir, &service_owner, None)?;
        if production || is_privileged_service(&service_owner) {
            validate_service_directory(&state_dir, &service_owner, !production)?;
        }
        let private_dir = state_dir.join("private");
        create_directory(&private_dir, &service_owner, None)?;
        let lock_path = private_dir.join("daemon.lock");
        reject_links(&lock_path)?;
        let mut lock_options = OpenOptions::new();
        lock_options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            lock_options
                .access_mode(0xc004_0000)
                .custom_flags(0x0020_0000);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            lock_options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let lock = lock_options
            .open(&lock_path)
            .map_err(|_| ConnectError::new("storage_failed"))?;
        protect_file(&lock, &service_owner, None, false)?;
        lock.try_lock_exclusive()
            .map_err(|_| ConnectError::new("busy"))?;
        Ok(Self {
            private_dir,
            token_file,
            owner,
            service_owner,
            _lock: lock,
        })
    }

    pub fn private_dir(&self) -> &Path {
        &self.private_dir
    }

    pub fn token_file(&self) -> &Path {
        &self.token_file
    }

    pub fn publish_ipc_certificate(&self, pem: &[u8]) -> Result<PathBuf> {
        let parent = self
            .token_file
            .parent()
            .ok_or_else(|| ConnectError::new("storage_failed"))?;
        create_directory(parent, &self.service_owner, Some(&self.owner))?;
        let path = parent.join("ipc-ca.pem");
        atomic_write(&path, pem, &self.service_owner, Some(&self.owner))?;
        Ok(path)
    }

    // Call only after the exclusive loopback listener is bound.
    pub fn rotate_ipc_token(&self) -> Result<SecretString> {
        let parent = self
            .token_file
            .parent()
            .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
        create_directory(parent, &self.service_owner, Some(&self.owner))?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        let token = SecretString::new(bytes.iter().map(|b| format!("{b:02x}")).collect());
        atomic_write(
            &self.token_file,
            token.expose().as_bytes(),
            &self.service_owner,
            Some(&self.owner),
        )?;
        Ok(token)
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || name == "."
            || name == ".."
        {
            return Err(ConnectError::new("storage_failed"));
        }
        Ok(self.private_dir.join(name))
    }

    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let Some(bytes) = self.read_secret(name)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| ConnectError::new("storage_failed"))
    }

    pub fn save<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let bytes = Zeroizing::new(
            serde_json::to_vec(value).map_err(|_| ConnectError::new("storage_failed"))?,
        );
        self.write_secret(name, &bytes)
    }

    pub fn read_secret(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path(name)?;
        if !path.exists() {
            return Ok(None);
        }
        reject_links(&path)?;
        validate_private_path(&path, &self.service_owner)?;
        let bytes = read_bounded(&path)?;
        unprotect_secret(&bytes).map(Some)
    }

    pub fn write_secret(&self, name: &str, value: &[u8]) -> Result<()> {
        let path = self.path(name)?;
        let bytes = protect_secret(value, "LinkletConnectSecret")?;
        atomic_write(&path, &bytes, &self.service_owner, None)
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        let path = self.path(name)?;
        reject_links(&path)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(ConnectError::new("storage_failed")),
        }
    }

    pub fn write_tool_file(&self, name: &str, value: &[u8]) -> Result<PathBuf> {
        let path = self.path(name)?;
        atomic_write(&path, value, &self.service_owner, None)?;
        Ok(path)
    }

    pub fn write_windows_tunnel_config(&self, value: &[u8]) -> Result<PathBuf> {
        #[cfg(windows)]
        if self.service_owner != "S-1-5-18" {
            return Err(ConnectError::new("unsafe_permissions"));
        }
        let bytes = protect_secret(value, "LinkletConnect")?;
        self.write_tool_file("LinkletConnect.conf.dpapi", &bytes)
    }

    pub fn read_tool_file(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path(name)?;
        if !path.exists() {
            return Ok(None);
        }
        reject_links(&path)?;
        validate_private_path(&path, &self.service_owner)?;
        read_bounded(&path).map(Some)
    }

    pub fn clear_credentials(&self) -> Result<()> {
        let mut failed = false;
        for name in ["session.json", "wg.key", "identity.json"] {
            failed |= self.remove(name).is_err();
        }
        if failed {
            Err(ConnectError::new("storage_failed"))
        } else {
            Ok(())
        }
    }
}

pub fn read_ipc_token(path: &Path) -> Result<SecretString> {
    reject_links(path)?;
    crate::permissions::validate_ipc_file(path)?;
    let bytes = read_bounded(path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| ConnectError::new("storage_failed"))?
        .trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConnectError::new("storage_failed"));
    }
    Ok(SecretString::new(text.to_owned()))
}

pub fn read_public_file(path: &Path) -> Result<String> {
    reject_links(path)?;
    let bytes = read_bounded(path)?;
    std::str::from_utf8(&bytes)
        .map(|v| v.trim().to_owned())
        .map_err(|_| ConnectError::new("configuration_invalid"))
}

fn read_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path).map_err(|_| ConnectError::new("storage_failed"))?;
    let metadata = file
        .metadata()
        .map_err(|_| ConnectError::new("storage_failed"))?;
    if !metadata.is_file() || metadata.len() > MAX_STORED_BYTES {
        return Err(ConnectError::new("storage_failed"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    (&mut file)
        .take(MAX_STORED_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ConnectError::new("storage_failed"))?;
    if bytes.len() as u64 > MAX_STORED_BYTES {
        return Err(ConnectError::new("storage_failed"));
    }
    Ok(bytes)
}

pub fn reject_links(path: &Path) -> Result<()> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    let mut walked = PathBuf::new();
    for component in path.components() {
        walked.push(component.as_os_str());
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&walked) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err(ConnectError::new("unsafe_permissions"));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err(ConnectError::new("unsafe_permissions")),
        }
    }
    Ok(())
}

fn create_directory(path: &Path, service: &str, ipc_owner: Option<&str>) -> Result<()> {
    reject_links(path)?;
    let mut missing = Vec::new();
    for parent in path.ancestors() {
        if parent.exists() {
            break;
        }
        missing.push(parent.to_path_buf());
    }
    for directory in missing.into_iter().rev() {
        fs::create_dir(&directory).map_err(|_| ConnectError::new("storage_failed"))?;
        protect_path(&directory, service, ipc_owner, true)?;
    }
    protect_path(path, service, ipc_owner, true)
}

#[cfg(unix)]
fn validate_service_directory(path: &Path, service: &str, allow_sticky: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let uid = service
        .parse::<u32>()
        .map_err(|_| ConnectError::new("unsafe_permissions"))?;
    for parent in path.ancestors() {
        let metadata = fs::metadata(parent).map_err(|_| ConnectError::new("unsafe_permissions"))?;
        if metadata.uid() != uid
            || metadata.mode() & 0o022 != 0 && !(allow_sticky && metadata.mode() & 0o1000 != 0)
        {
            return Err(ConnectError::new("unsafe_permissions"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_service_directory(path: &Path, service: &str, _allow_sticky: bool) -> Result<()> {
    for parent in path.ancestors() {
        if is_windows_shared_root(parent) {
            break;
        }
        windows::validate_acl(parent, service, true)?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn is_windows_shared_root(path: &Path) -> bool {
    let path = path.to_string_lossy();
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    matches!(
        path.to_ascii_lowercase().as_str(),
        "c:\\" | "c:\\programdata" | "c:\\program files" | "c:\\windows"
    )
}

fn atomic_write(path: &Path, bytes: &[u8], service: &str, ipc_owner: Option<&str>) -> Result<()> {
    reject_links(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| ConnectError::new("storage_failed"))?;
    reject_links(parent)?;
    let tmp = parent.join(format!("{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options
                .access_mode(0x4000_0000 | 0x0004_0000)
                .custom_flags(0x0020_0000);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|_| ConnectError::new("storage_failed"))?;
        // No data is written until the restrictive ACL has been applied.
        protect_file(&file, service, ipc_owner, false)?;
        file.write_all(bytes)
            .map_err(|_| ConnectError::new("storage_failed"))?;
        file.sync_all()
            .map_err(|_| ConnectError::new("storage_failed"))?;
        drop(file);
        replace_file(&tmp, path)?;
        #[cfg(unix)]
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| ConnectError::new("storage_failed"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(unix)]
fn replace_file(from: &Path, to: &Path) -> Result<()> {
    fs::rename(from, to).map_err(|_| ConnectError::new("storage_failed"))
}

#[cfg(unix)]
pub fn current_principal() -> Result<String> {
    // SAFETY: geteuid has no arguments or ownership requirements.
    Ok(unsafe { libc::geteuid() }.to_string())
}

#[cfg(unix)]
fn is_privileged_service(principal: &str) -> bool {
    principal == "0"
}

#[cfg(unix)]
fn validate_principal(principal: &str) -> Result<()> {
    principal
        .parse::<libc::uid_t>()
        .map(|_| ())
        .map_err(|_| ConnectError::new("configuration_invalid"))
}

#[cfg(unix)]
fn protect_path(
    path: &Path,
    service: &str,
    ipc_owner: Option<&str>,
    directory: bool,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_NOFOLLOW | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 },
        )
        .open(path)
        .map_err(|_| ConnectError::new("unsafe_permissions"))?;
    protect_file(&file, service, ipc_owner, directory)
}

#[cfg(unix)]
fn protect_file(
    file: &File,
    service: &str,
    ipc_owner: Option<&str>,
    directory: bool,
) -> Result<()> {
    crate::permissions::protect(file, service, ipc_owner, directory)
}

#[cfg(unix)]
pub fn validate_private_path(path: &Path, expected_owner: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| ConnectError::new("unsafe_permissions"))?;
    let expected = expected_owner
        .parse::<u32>()
        .map_err(|_| ConnectError::new("unsafe_permissions"))?;
    if metadata.uid() != expected || metadata.mode() & 0o077 != 0 {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    Ok(())
}

#[cfg(unix)]
fn protect_secret(value: &[u8], _description: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(value.to_vec()))
}

#[cfg(unix)]
fn unprotect_secret(value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(value.to_vec()))
}

#[cfg(windows)]
mod windows {
    use std::{
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree},
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetNamedSecurityInfoW, SE_FILE_OBJECT, SetSecurityInfo,
            },
            Cryptography::{
                CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
            },
            DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorDacl,
            GetTokenInformation, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW},
        System::{
            SystemServices::ACCESS_ALLOWED_ACE_TYPE,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    use super::*;

    pub fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn current_principal() -> Result<String> {
        // SAFETY: all buffers and handles below remain alive for each Windows API call.
        unsafe {
            let mut token = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let mut needed = 0;
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
            let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            sid_string(user.User.Sid)
        }
    }

    unsafe fn sid_string(sid: *mut std::ffi::c_void) -> Result<String> {
        let mut string = ptr::null_mut();
        // SAFETY: caller passes a SID contained in a live Windows-owned security buffer.
        if unsafe { ConvertSidToStringSidW(sid, &mut string) } == 0 {
            return Err(ConnectError::new("unsafe_permissions"));
        }
        let mut len = 0;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated allocated string.
        while unsafe { *string.add(len) } != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string, len) });
        unsafe {
            LocalFree(string.cast());
        }
        Ok(text)
    }

    pub fn protect_path(
        path: &Path,
        service: &str,
        ipc_owner: Option<&str>,
        directory: bool,
    ) -> Result<()> {
        let file = OpenOptions::new()
            .access_mode(0x0006_0080)
            .custom_flags(0x0020_0000 | if directory { 0x0200_0000 } else { 0 })
            .open(path)
            .map_err(|_| ConnectError::new("unsafe_permissions"))?;
        protect_file(&file, service, ipc_owner, directory)
    }

    pub fn protect_file(
        file: &File,
        service: &str,
        ipc_owner: Option<&str>,
        directory: bool,
    ) -> Result<()> {
        validate_principal(service)?;
        if let Some(owner) = ipc_owner {
            validate_principal(owner)?;
        }
        let inherit = if directory { "OICI" } else { "" };
        let owner_ace = ipc_owner
            .filter(|o| *o != service)
            .map(|o| {
                format!(
                    "(A;{inherit};{};;;{o})",
                    if directory { "FRFX" } else { "FR" }
                )
            })
            .unwrap_or_default();
        let sddl = format!("D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;{service}){owner_ace}");
        let sddl = wide(std::ffi::OsStr::new(&sddl));
        // SAFETY: the descriptor is allocated by Windows, applied, then freed exactly once.
        unsafe {
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            ) == 0
            {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl = ptr::null_mut();
            if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) == 0
                || present == 0
            {
                LocalFree(descriptor);
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let error = SetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            );
            LocalFree(descriptor);
            if error != 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
        }
        Ok(())
    }

    pub fn validate_acl(path: &Path, expected_owner: &str, executable: bool) -> Result<()> {
        let path = wide(path.as_os_str());
        // SAFETY: the security descriptor owns all pointers used until LocalFree below.
        unsafe {
            let mut descriptor = ptr::null_mut();
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut owner = ptr::null_mut();
            let result = GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            );
            if result != 0 || dacl.is_null() {
                if !descriptor.is_null() {
                    LocalFree(descriptor);
                }
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let result = (|| {
                let owner = sid_string(owner)?;
                if owner != "S-1-5-18"
                    && owner != expected_owner
                    && !(executable
                        && (owner == "S-1-5-32-544"
                            || owner
                                == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"))
                {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
                if GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of_val(&info) as u32,
                    AclSizeInformation,
                ) == 0
                {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                for index in 0..info.AceCount {
                    let mut raw = ptr::null_mut();
                    if GetAce(dacl, index, &mut raw) == 0 {
                        return Err(ConnectError::new("unsafe_permissions"));
                    }
                    let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
                    if ace.Header.AceFlags & 0x08 != 0 {
                        continue;
                    }
                    if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
                        if matches!(ace.Header.AceType, 5 | 9 | 11) {
                            return Err(ConnectError::new("unsafe_permissions"));
                        }
                        continue;
                    }
                    let sid = sid_string((&ace.SidStart as *const u32).cast_mut().cast())?;
                    let is_trusted = sid == "S-1-5-18"
                        || sid == expected_owner
                        || (executable
                            && (sid == "S-1-5-32-544"
                                || sid
                                    == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
                    let unsafe_mask = if executable {
                        0x1000_0000 | 0x4000_0000 | 0x000d_0156
                    } else {
                        u32::MAX
                    };
                    if !is_trusted && ace.Mask & unsafe_mask != 0 {
                        return Err(ConnectError::new("unsafe_permissions"));
                    }
                }
                Ok(())
            })();
            LocalFree(descriptor);
            result
        }
    }

    pub fn replace_file(from: &Path, to: &Path) -> Result<()> {
        let from = wide(from.as_os_str());
        let to = wide(to.as_os_str());
        // SAFETY: both paths are valid NUL-terminated strings.
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(ConnectError::new("storage_failed"));
        }
        Ok(())
    }

    pub fn protect_secret(value: &[u8], description: &str) -> Result<Zeroizing<Vec<u8>>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: value.len() as u32,
            pbData: value.as_ptr().cast_mut(),
        };
        let description = wide(std::ffi::OsStr::new(description));
        // SAFETY: DPAPI receives borrowed input and returns a Windows allocation freed below.
        unsafe {
            let mut output: CRYPT_INTEGER_BLOB = std::mem::zeroed();
            if CryptProtectData(
                &input,
                description.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            ) == 0
            {
                return Err(ConnectError::new("storage_failed"));
            }
            let bytes = Zeroizing::new(
                std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec(),
            );
            LocalFree(output.pbData.cast());
            Ok(bytes)
        }
    }

    pub fn unprotect_secret(value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: value.len() as u32,
            pbData: value.as_ptr().cast_mut(),
        };
        // SAFETY: DPAPI receives borrowed input and returns a Windows allocation freed below.
        unsafe {
            let mut output: CRYPT_INTEGER_BLOB = std::mem::zeroed();
            if CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            ) == 0
            {
                return Err(ConnectError::new("storage_failed"));
            }
            let bytes = Zeroizing::new(
                std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec(),
            );
            std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
            LocalFree(output.pbData.cast());
            Ok(bytes)
        }
    }

    pub fn validate_principal(principal: &str) -> Result<()> {
        if !principal.starts_with("S-1-")
            || !principal
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
        {
            return Err(ConnectError::new("configuration_invalid"));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use windows::{current_principal, validate_acl};
#[cfg(windows)]
use windows::{
    protect_file, protect_path, protect_secret, replace_file, unprotect_secret, validate_principal,
};
#[cfg(windows)]
fn is_privileged_service(principal: &str) -> bool {
    principal == "S-1-5-18"
}
#[cfg(windows)]
pub fn validate_private_path(path: &Path, expected_owner: &str) -> Result<()> {
    windows::validate_acl(path, expected_owner, false)
}
