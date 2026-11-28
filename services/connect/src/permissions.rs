#[cfg(unix)]
use std::fs::File;
use std::path::Path;

use crate::{ConnectError, Result};

// Linux's POSIX access ACL xattr. Only the named desktop UID can read/traverse;
// the owning service keeps all writes, and neither the group nor others get access.
pub fn linux_read_acl(uid: u32, directory: bool) -> Vec<u8> {
    let read = if directory { 5u16 } else { 4u16 };
    let mut bytes = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (1u16, if directory { 7 } else { 6 }, u32::MAX),
        (2, read, uid),
        (4, 0, u32::MAX),
        (16, read, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(permissions.to_le_bytes());
        bytes.extend(id.to_le_bytes());
    }
    bytes
}

pub fn validate_linux_read_acl(bytes: &[u8], uid: u32, service_reader: bool) -> Result<()> {
    if bytes.len() != 44 || bytes[..4] != 2u32.to_le_bytes() {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    let named = u32::from_le_bytes(
        bytes[16..20]
            .try_into()
            .map_err(|_| ConnectError::new("unsafe_permissions"))?,
    );
    if (!service_reader && named != uid) || bytes != linux_read_acl(named, false) {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    Ok(())
}

#[cfg(unix)]
pub fn protect(file: &File, service: &str, desktop: Option<&str>, directory: bool) -> Result<()> {
    use std::os::fd::AsRawFd;
    let uid = service
        .parse::<libc::uid_t>()
        .map_err(|_| ConnectError::new("unsafe_permissions"))?;
    let desktop = desktop
        .map(|s| s.parse::<u32>())
        .transpose()
        .map_err(|_| ConnectError::new("unsafe_permissions"))?
        .filter(|u| *u != uid);
    // SAFETY: all operations target the already-open descriptor, never a mutable pathname.
    if unsafe { libc::fchown(file.as_raw_fd(), uid, !0 as libc::gid_t) } != 0
        || unsafe { libc::fchmod(file.as_raw_fd(), if directory { 0o700 } else { 0o600 }) } != 0
    {
        return Err(ConnectError::new("unsafe_permissions"));
    }
    #[cfg(target_os = "linux")]
    if let Some(desktop) = desktop {
        let acl = linux_read_acl(desktop, directory);
        // SAFETY: fd is live, and the attribute name and bounded ACL buffer are valid.
        if unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        } != 0
        {
            return Err(ConnectError::new("unsafe_permissions"));
        }
    }
    #[cfg(target_os = "macos")]
    macos::set(file, desktop, directory)?;
    Ok(())
}

pub fn validate_ipc_file(path: &Path) -> Result<()> {
    crate::store::reject_links(path)?;
    #[cfg(windows)]
    return crate::store::validate_private_path(path, &crate::store::current_principal()?);
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| ConnectError::new("unsafe_permissions"))?;
        let metadata = file
            .metadata()
            .map_err(|_| ConnectError::new("unsafe_permissions"))?;
        // SAFETY: geteuid has no arguments or ownership requirements.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || !matches!(metadata.uid(), 0) && metadata.uid() != uid
            || metadata.mode() & 0o007 != 0
        {
            return Err(ConnectError::new("unsafe_permissions"));
        }
        #[cfg(target_os = "linux")]
        if metadata.mode() & 0o070 != 0 {
            let mut acl = [0u8; 256];
            // SAFETY: the live descriptor, attribute name, and writable buffer remain valid.
            let size = unsafe {
                libc::fgetxattr(
                    file.as_raw_fd(),
                    c"system.posix_acl_access".as_ptr(),
                    acl.as_mut_ptr().cast(),
                    acl.len(),
                )
            };
            if size < 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            validate_linux_read_acl(&acl[..size as usize], uid, uid == 0)?;
        }
        #[cfg(target_os = "macos")]
        {
            if metadata.mode() & 0o070 != 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            macos::validate(&file, uid)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::{ffi::c_void, os::fd::AsRawFd, ptr};

    const READ: u64 = (1 << 1) | (1 << 7) | (1 << 9) | (1 << 11);
    type Acl = *mut c_void;
    unsafe extern "C" {
        fn mbr_uid_to_uuid(uid: u32, uuid: *mut u8) -> i32;
        fn acl_init(count: i32) -> Acl;
        fn acl_free(object: *mut c_void) -> i32;
        fn acl_create_entry(acl: *mut Acl, entry: *mut Acl) -> i32;
        fn acl_set_tag_type(entry: Acl, tag: i32) -> i32;
        fn acl_set_qualifier(entry: Acl, qualifier: *const c_void) -> i32;
        fn acl_set_permset_mask_np(entry: Acl, mask: u64) -> i32;
        fn acl_set_fd(fd: i32, acl: Acl) -> i32;
        fn acl_get_fd(fd: i32) -> Acl;
        fn acl_get_entry(acl: Acl, entry_id: i32, entry: *mut Acl) -> i32;
        fn acl_get_tag_type(entry: Acl, tag: *mut i32) -> i32;
        fn acl_get_qualifier(entry: Acl) -> *mut c_void;
        fn acl_get_permset_mask_np(entry: Acl, mask: *mut u64) -> i32;
    }

    struct OwnedAcl(Acl);
    impl Drop for OwnedAcl {
        fn drop(&mut self) {
            unsafe {
                acl_free(self.0);
            }
        }
    }

    pub fn set(file: &File, desktop: Option<u32>, directory: bool) -> Result<()> {
        // SAFETY: Darwin ACL objects and UUID buffers stay live for each call and are freed once.
        unsafe {
            let mut acl = acl_init(i32::from(desktop.is_some()));
            if acl.is_null() {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            if let Some(uid) = desktop {
                let mut uuid = [0u8; 16];
                let mut entry = ptr::null_mut();
                if mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) != 0
                    || acl_create_entry(&mut acl, &mut entry) != 0
                {
                    acl_free(acl);
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                let owned = OwnedAcl(acl);
                if acl_set_tag_type(entry, 1) != 0
                    || acl_set_qualifier(entry, uuid.as_ptr().cast()) != 0
                    || acl_set_permset_mask_np(entry, READ | if directory { 1 << 3 } else { 0 })
                        != 0
                    || acl_set_fd(file.as_raw_fd(), owned.0) != 0
                {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
            } else {
                let owned = OwnedAcl(acl);
                if acl_set_fd(file.as_raw_fd(), owned.0) != 0 {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
            }
        }
        Ok(())
    }

    pub fn validate(file: &File, uid: u32) -> Result<()> {
        // SAFETY: all ACL-owned entry pointers are used only while their owner is live.
        unsafe {
            let acl = acl_get_fd(file.as_raw_fd());
            if acl.is_null() {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let owned = OwnedAcl(acl);
            let mut entry = ptr::null_mut();
            let mut uuid = [0u8; 16];
            if mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) != 0 {
                return Err(ConnectError::new("unsafe_permissions"));
            }
            let mut id = 0;
            let mut count = 0;
            loop {
                let found = acl_get_entry(owned.0, id, &mut entry);
                if found == -1 {
                    break;
                }
                if found != 0 {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                id = -1;
                count += 1;
                let mut tag = 0;
                let mut mask = 0;
                if count > 1
                    || acl_get_tag_type(entry, &mut tag) != 0
                    || tag != 1
                    || acl_get_permset_mask_np(entry, &mut mask) != 0
                    || mask != READ
                {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                let qualifier = acl_get_qualifier(entry);
                if qualifier.is_null() {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
                let matches = std::slice::from_raw_parts(qualifier.cast::<u8>(), 16) == uuid;
                acl_free(qualifier);
                if uid != 0 && !matches {
                    return Err(ConnectError::new("unsafe_permissions"));
                }
            }
            Ok(())
        }
    }
}
