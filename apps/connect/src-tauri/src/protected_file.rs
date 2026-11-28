use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug)]
pub enum FileError {
    Unavailable,
    Permissions,
}

pub fn token_path() -> Result<PathBuf, FileError> {
    if let Some(path) = std::env::var_os("LINKLET_IPC_TOKEN_FILE") {
        if path.is_empty() {
            return Err(FileError::Unavailable);
        }
        return Ok(PathBuf::from(path));
    }
    default_token_path()
}

#[cfg(windows)]
fn default_token_path() -> Result<PathBuf, FileError> {
    Ok(
        PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(FileError::Unavailable)?)
            .join("Linklet")
            .join("Connect")
            .join("ipc.token"),
    )
}

#[cfg(target_os = "linux")]
fn default_token_path() -> Result<PathBuf, FileError> {
    let state = match std::env::var_os("XDG_STATE_HOME") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(std::env::var_os("HOME").ok_or(FileError::Unavailable)?)
            .join(".local/state"),
    };
    Ok(state.join("linklet/connect/ipc.token"))
}

#[cfg(target_os = "macos")]
fn default_token_path() -> Result<PathBuf, FileError> {
    Ok(
        PathBuf::from(std::env::var_os("HOME").ok_or(FileError::Unavailable)?)
            .join("Library/Application Support/Linklet/Connect/ipc.token"),
    )
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn default_token_path() -> Result<PathBuf, FileError> {
    Err(FileError::Unavailable)
}

pub fn read_token(path: &Path) -> Result<Zeroizing<String>, FileError> {
    let file = open_protected(path, true, 128)?;
    let mut text = Zeroizing::new(String::new());
    file.take(129)
        .read_to_string(&mut text)
        .map_err(|_| FileError::Unavailable)?;
    let token = text.trim();
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(FileError::Unavailable);
    }
    Ok(Zeroizing::new(token.to_owned()))
}

pub fn read_pin(token_path: &Path) -> Result<Vec<u8>, FileError> {
    let path = token_path
        .parent()
        .ok_or(FileError::Unavailable)?
        .join("ipc-ca.pem");
    let file = open_protected(&path, false, 16_384)?;
    let mut bytes = Vec::new();
    file.take(16_385)
        .read_to_end(&mut bytes)
        .map_err(|_| FileError::Unavailable)?;
    if bytes.is_empty() || bytes.len() > 16_384 {
        return Err(FileError::Unavailable);
    }
    Ok(bytes)
}

fn open_protected(path: &Path, secret: bool, max_len: u64) -> Result<File, FileError> {
    #[cfg(unix)]
    return open_unix(path, secret, max_len);
    #[cfg(not(unix))]
    open_non_unix(path, secret, max_len)
}

#[cfg(not(unix))]
fn open_non_unix(path: &Path, secret: bool, max_len: u64) -> Result<File, FileError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|_| FileError::Unavailable)?;
    let metadata = file.metadata().map_err(|_| FileError::Unavailable)?;
    if !metadata.is_file() || metadata.len() > max_len {
        return Err(FileError::Permissions);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(FileError::Permissions);
        }
        windows_acl::check(&file, secret)?;
    }
    #[cfg(not(any(unix, windows)))]
    return Err(FileError::Permissions);
    Ok(file)
}

#[cfg(unix)]
fn open_unix(path: &Path, secret: bool, max_len: u64) -> Result<File, FileError> {
    use crate::unix_permissions::{check_directory, check_file};
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Component;

    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| FileError::Unavailable)?
            .join(path)
    };
    let mut names = Vec::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                names.push(CString::new(name.as_bytes()).map_err(|_| FileError::Permissions)?)
            }
            _ => return Err(FileError::Permissions),
        }
    }
    let (name, parents) = names.split_last().ok_or(FileError::Permissions)?;
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
        .map_err(|_| FileError::Unavailable)?;
    let mut directories = vec![root];
    check_directory(&directories[0], false)?;
    for name in parents {
        // Retain every directory FD. Replacing a pathname cannot redirect subsequent reads.
        let descriptor = unsafe {
            libc::openat(
                directories.last().unwrap().as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(FileError::Permissions);
        }
        let directory = unsafe { File::from_raw_fd(descriptor) };
        check_directory(&directory, false)?;
        directories.push(directory);
    }
    let descriptor = unsafe {
        libc::openat(
            directories.last().unwrap().as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(FileError::Unavailable);
    }
    let file = unsafe { File::from_raw_fd(descriptor) };
    let metadata = file.metadata().map_err(|_| FileError::Unavailable)?;
    if !metadata.is_file() || metadata.len() > max_len {
        return Err(FileError::Permissions);
    }
    if metadata.uid() == 0 {
        if parents.len() < 2 {
            return Err(FileError::Permissions);
        }
        for directory in &directories {
            check_directory(directory, true)?;
        }
    }
    check_file(&file, secret)?;
    Ok(file)
}

#[cfg(windows)]
mod windows_acl {
    use super::FileError;
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{addr_of, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
        EqualSid, GetAce, GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSID,
        TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct TokenHandle(HANDLE);
    impl Drop for TokenHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    struct Descriptor(*mut c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0) };
        }
    }

    pub fn check(file: &File, secret: bool) -> Result<(), FileError> {
        // Inspect the already-opened file handle to avoid a path/ACL check race.
        unsafe {
            let mut owner: PSID = null_mut();
            let mut dacl: *mut ACL = null_mut();
            let mut descriptor = null_mut();
            if GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            ) != ERROR_SUCCESS
            {
                return Err(FileError::Permissions);
            }
            let _descriptor = Descriptor(descriptor);
            if owner.is_null() || dacl.is_null() {
                return Err(FileError::Permissions);
            }
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(FileError::Permissions);
            }
            let token = TokenHandle(token);
            let mut length = 0;
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length);
            if length == 0 {
                return Err(FileError::Permissions);
            }
            let mut token_buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token.0,
                TokenUser,
                token_buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            ) == 0
            {
                return Err(FileError::Permissions);
            }
            let user = (*(token_buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid;
            let mut system_buffer = [0usize; 16];
            let mut admin_buffer = [0usize; 16];
            let mut sid_len = size_of_val(&system_buffer) as u32;
            if CreateWellKnownSid(
                WinLocalSystemSid,
                null_mut(),
                system_buffer.as_mut_ptr().cast(),
                &mut sid_len,
            ) == 0
            {
                return Err(FileError::Permissions);
            }
            let mut sid_len = size_of_val(&admin_buffer) as u32;
            if CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                admin_buffer.as_mut_ptr().cast(),
                &mut sid_len,
            ) == 0
            {
                return Err(FileError::Permissions);
            }
            let system = system_buffer.as_mut_ptr().cast();
            let admins = admin_buffer.as_mut_ptr().cast();
            if EqualSid(owner, user) == 0 && EqualSid(owner, system) == 0 {
                return Err(FileError::Permissions);
            }
            // Other principals may read a public certificate, but may never replace it.
            const MUTATING_ACCESS: u32 = 0x4000_0000 | 0x1000_0000 | 0x000d_0116;
            for index in 0..(*dacl).AceCount as u32 {
                let mut ace = null_mut();
                if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
                    return Err(FileError::Permissions);
                }
                let header = &*(ace.cast::<ACE_HEADER>());
                if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0
                    || header.AceType == ACCESS_DENIED_ACE_TYPE as u8
                {
                    continue;
                }
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
                    return Err(FileError::Permissions);
                }
                let access = ace.cast::<ACCESS_ALLOWED_ACE>();
                let sid = addr_of!((*access).SidStart).cast_mut().cast();
                let trusted = EqualSid(sid, user) != 0
                    || EqualSid(sid, system) != 0
                    || EqualSid(sid, admins) != 0;
                if !trusted && (secret || (*access).Mask & MUTATING_ACCESS != 0) {
                    return Err(FileError::Permissions);
                }
            }
            Ok(())
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn token_rejects_world_readable_files_and_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ipc.token");
        std::fs::write(&path, "ab".repeat(32)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(read_token(&path), Err(FileError::Permissions)));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        if unsafe { libc::geteuid() } == 0 {
            // A root-owned token below writable /tmp is not a production credential.
            assert!(read_token(&path).is_err());
        } else {
            assert_eq!(read_token(&path).unwrap().len(), 64);
        }
        let link = directory.path().join("link.token");
        symlink(&path, &link).unwrap();
        assert!(read_token(&link).is_err());
    }

    #[test]
    fn directory_symlinks_and_untrusted_writable_ancestors_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let private = directory.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let token = private.join("ipc.token");
        std::fs::write(&token, "ab".repeat(32)).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("linked-directory");
        symlink(&private, &link).unwrap();
        assert!(read_token(&link.join("ipc.token")).is_err());
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(read_token(&token), Err(FileError::Permissions)));
    }
}
