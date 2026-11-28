use crate::protected_file::FileError;

#[derive(Clone, Copy)]
enum Object {
    Token,
    Pin,
    Directory { production: bool },
}

fn basic(owner: u32, current: u32, mode: u32, object: Object) -> Result<(), FileError> {
    if owner != 0 && owner != current {
        return Err(FileError::Permissions);
    }
    match object {
        Object::Directory { production } => {
            if production && owner != 0 {
                return Err(FileError::Permissions);
            }
            let dev_sticky_root = !production && owner == 0 && mode & 0o1000 != 0;
            if mode & 0o022 != 0 && !dev_sticky_root {
                return Err(FileError::Permissions);
            }
        }
        _ => {
            if mode & 0o111 != 0 || mode & 0o022 != 0 || mode & 0o400 == 0 {
                return Err(FileError::Permissions);
            }
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq)]
struct PosixEntry {
    tag: u16,
    permissions: u16,
    id: u32,
}

#[cfg(any(target_os = "linux", test))]
fn posix_entries(bytes: &[u8]) -> Result<Vec<PosixEntry>, FileError> {
    if bytes.len() < 4
        || bytes.len() > 1028
        || !(bytes.len() - 4).is_multiple_of(8)
        || u32::from_le_bytes(bytes[..4].try_into().unwrap()) != 2
    {
        return Err(FileError::Permissions);
    }
    bytes[4..]
        .chunks_exact(8)
        .map(|entry| {
            let parsed = PosixEntry {
                tag: u16::from_le_bytes(entry[..2].try_into().unwrap()),
                permissions: u16::from_le_bytes(entry[2..4].try_into().unwrap()),
                id: u32::from_le_bytes(entry[4..].try_into().unwrap()),
            };
            if ![1, 2, 4, 8, 16, 32].contains(&parsed.tag)
                || parsed.permissions & !7 != 0
                || ([1, 4, 16, 32].contains(&parsed.tag) && parsed.id != u32::MAX)
                || ([2, 8].contains(&parsed.tag) && parsed.id == u32::MAX)
            {
                return Err(FileError::Permissions);
            }
            Ok(parsed)
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn validate_posix(
    owner: u32,
    current: u32,
    mode: u32,
    acl: Option<&[u8]>,
    object: Object,
) -> Result<(), FileError> {
    basic(owner, current, mode, object)?;
    let Some(bytes) = acl else {
        if matches!(object, Object::Token)
            && (mode & 0o077 != 0 || (owner != current && current != 0))
        {
            return Err(FileError::Permissions);
        }
        return Ok(());
    };
    let entries = posix_entries(bytes)?;
    let mut seen = std::collections::HashSet::new();
    if entries
        .iter()
        .any(|entry| !seen.insert((entry.tag, entry.id)))
    {
        return Err(FileError::Permissions);
    }
    let permission = |tag| {
        entries
            .iter()
            .find(|entry| entry.tag == tag)
            .map(|entry| entry.permissions)
    };
    let (Some(user), Some(group), Some(other)) = (permission(1), permission(4), permission(32))
    else {
        return Err(FileError::Permissions);
    };
    let mask = permission(16);
    let expected_mode =
        (u32::from(user) << 6) | (u32::from(mask.unwrap_or(group)) << 3) | u32::from(other);
    if mode & 0o777 != expected_mode
        || (entries.iter().any(|entry| entry.tag == 2 || entry.tag == 8) && mask.is_none())
    {
        return Err(FileError::Permissions);
    }
    if matches!(object, Object::Token) {
        let named: Vec<_> = entries.iter().filter(|entry| entry.tag == 2).collect();
        if group != 0
            || other != 0
            || entries.iter().any(|entry| entry.tag == 8)
            || named.len() != 1
            || named[0].permissions != 4
            || mask != Some(4)
            || (named[0].id != current && current != 0)
        {
            return Err(FileError::Permissions);
        }
    } else {
        for entry in &entries {
            let trusted_owner =
                entry.tag == 1 || (entry.tag == 2 && (entry.id == 0 || entry.id == owner));
            if !trusted_owner && entry.permissions & 2 != 0 {
                return Err(FileError::Permissions);
            }
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
const MAC_READ: u64 = (1 << 1) | (1 << 7) | (1 << 9) | (1 << 11);
#[cfg(any(target_os = "macos", test))]
const MAC_SEARCH: u64 = 1 << 3;
#[cfg(any(target_os = "macos", test))]
const MAC_WRITE: u64 =
    (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10) | (1 << 12) | (1 << 13);
#[cfg(any(target_os = "macos", test))]
const MAC_KNOWN_RIGHTS: u64 = MAC_READ | MAC_SEARCH | MAC_WRITE | (1 << 20);
#[cfg(any(target_os = "macos", test))]
const MAC_KNOWN_FLAGS: u32 = (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8);

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Principal {
    User(u32),
    Group(u32),
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug)]
struct MacEntry {
    tag: i32,
    principal: Principal,
    rights: u64,
    flags: u32,
}

#[cfg(any(target_os = "macos", test))]
fn validate_mac(
    owner: u32,
    current: u32,
    mode: u32,
    entries: &[MacEntry],
    object: Object,
) -> Result<(), FileError> {
    basic(owner, current, mode, object)?;
    if entries.len() > 128 {
        return Err(FileError::Permissions);
    }
    let mut named_reads = 0;
    for entry in entries {
        if ![1, 2].contains(&entry.tag)
            || entry.rights & !MAC_KNOWN_RIGHTS != 0
            || entry.flags & !MAC_KNOWN_FLAGS != 0
        {
            return Err(FileError::Permissions);
        }
        if entry.tag == 2 {
            continue;
        } // Known deny ACEs cannot introduce access.
        if matches!(object, Object::Token) {
            let target =
                matches!(entry.principal, Principal::User(id) if id == current || current == 0);
            if !target || entry.rights != MAC_READ || entry.flags != 0 {
                return Err(FileError::Permissions);
            }
            named_reads += 1;
        } else {
            let trusted_owner =
                matches!(entry.principal, Principal::User(id) if id == 0 || id == owner);
            if !trusted_owner && entry.rights & MAC_WRITE != 0 {
                return Err(FileError::Permissions);
            }
        }
    }
    if matches!(object, Object::Token)
        && (mode & 0o077 != 0
            || named_reads > 1
            || (owner != current && current != 0 && named_reads != 1))
    {
        return Err(FileError::Permissions);
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn mac_entry_available(result: i32, errno: Option<i32>) -> Result<bool, FileError> {
    // Darwin differs from Linux: 0 is an entry, -1/EINVAL is the validated iterator's end.
    match (result, errno) {
        (0, _) => Ok(true),
        (-1, Some(22)) => Ok(false),
        _ => Err(FileError::Permissions),
    }
}

#[cfg(unix)]
pub(crate) fn check_file(file: &std::fs::File, secret: bool) -> Result<(), FileError> {
    check(file, if secret { Object::Token } else { Object::Pin })
}

#[cfg(unix)]
pub(crate) fn check_directory(file: &std::fs::File, production: bool) -> Result<(), FileError> {
    if !file
        .metadata()
        .map_err(|_| FileError::Permissions)?
        .is_dir()
    {
        return Err(FileError::Permissions);
    }
    check(file, Object::Directory { production })
}

#[cfg(unix)]
fn check(file: &std::fs::File, object: Object) -> Result<(), FileError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().map_err(|_| FileError::Permissions)?;
    let current = unsafe { libc::geteuid() };
    #[cfg(target_os = "linux")]
    return validate_posix(
        metadata.uid(),
        current,
        metadata.mode(),
        linux_acl(file)?.as_deref(),
        object,
    );
    #[cfg(target_os = "macos")]
    return validate_mac(
        metadata.uid(),
        current,
        metadata.mode(),
        &mac_acl(file)?,
        object,
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(FileError::Permissions)
}

#[cfg(target_os = "linux")]
fn linux_acl(file: &std::fs::File) -> Result<Option<Vec<u8>>, FileError> {
    use std::os::fd::AsRawFd;
    let mut bytes = vec![0u8; 1028];
    let length = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if length < 0 {
        return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA) {
            Ok(None)
        } else {
            Err(FileError::Permissions)
        };
    }
    bytes.truncate(length as usize);
    Ok(Some(bytes))
}

#[cfg(target_os = "macos")]
fn mac_acl(file: &std::fs::File) -> Result<Vec<MacEntry>, FileError> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;
    use std::ptr::null_mut;
    #[link(name = "System")]
    unsafe extern "C" {
        fn acl_get_fd(fd: i32) -> *mut c_void;
        fn acl_valid(acl: *mut c_void) -> i32;
        fn acl_get_entry(acl: *mut c_void, entry_id: i32, entry: *mut *mut c_void) -> i32;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut i32) -> i32;
        fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
        fn acl_get_permset_mask_np(entry: *mut c_void, rights: *mut u64) -> i32;
        fn acl_get_flagset_np(object: *mut c_void, flags: *mut *mut c_void) -> i32;
        fn acl_get_flag_np(flags: *mut c_void, flag: i32) -> i32;
        fn acl_free(object: *mut c_void) -> i32;
        fn mbr_uuid_to_id(uuid: *const u8, id: *mut u32, kind: *mut i32) -> i32;
        fn mbr_uid_to_uuid(id: u32, uuid: *mut u8) -> i32;
        fn mbr_gid_to_uuid(id: u32, uuid: *mut u8) -> i32;
    }
    struct AclAllocation(*mut c_void);
    impl Drop for AclAllocation {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    acl_free(self.0);
                }
            }
        }
    }
    unsafe fn flags(object: *mut c_void) -> Result<u32, FileError> {
        let mut set = null_mut();
        if unsafe { acl_get_flagset_np(object, &mut set) } != 0 || set.is_null() {
            return Err(FileError::Permissions);
        }
        let mut flags = 0;
        for shift in 0..32 {
            let bit = 1u32 << shift;
            match unsafe { acl_get_flag_np(set, bit as i32) } {
                1 => flags |= bit,
                0 => {}
                _ => return Err(FileError::Permissions),
            }
        }
        Ok(flags)
    }
    let pointer = unsafe { acl_get_fd(file.as_raw_fd()) };
    if pointer.is_null() {
        return Err(FileError::Permissions);
    }
    let acl = AclAllocation(pointer);
    if unsafe { acl_valid(acl.0) } != 0 {
        return Err(FileError::Permissions);
    }
    if unsafe { flags(acl.0)? } & !(1 << 17) != 0 {
        return Err(FileError::Permissions);
    }
    let mut result = Vec::new();
    let mut position = 0;
    loop {
        let mut entry = null_mut();
        let found = unsafe { acl_get_entry(acl.0, position, &mut entry) };
        if !mac_entry_available(found, std::io::Error::last_os_error().raw_os_error())? {
            break;
        }
        if entry.is_null() || result.len() >= 128 {
            return Err(FileError::Permissions);
        }
        position = -1;
        let mut tag = 0;
        let mut rights = 0;
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0
            || unsafe { acl_get_permset_mask_np(entry, &mut rights) } != 0
        {
            return Err(FileError::Permissions);
        }
        let qualifier = AclAllocation(unsafe { acl_get_qualifier(entry) });
        if qualifier.0.is_null() {
            return Err(FileError::Permissions);
        }
        let uuid = unsafe { std::slice::from_raw_parts(qualifier.0.cast::<u8>(), 16) };
        let mut id = 0;
        let mut kind = -1;
        if unsafe { mbr_uuid_to_id(uuid.as_ptr(), &mut id, &mut kind) } != 0 {
            return Err(FileError::Permissions);
        }
        let mut canonical = [0u8; 16];
        let principal = match kind {
            0 if unsafe { mbr_uid_to_uuid(id, canonical.as_mut_ptr()) } == 0 => Principal::User(id),
            1 if unsafe { mbr_gid_to_uuid(id, canonical.as_mut_ptr()) } == 0 => {
                Principal::Group(id)
            }
            _ => return Err(FileError::Permissions),
        };
        if uuid != canonical {
            return Err(FileError::Permissions);
        }
        result.push(MacEntry {
            tag,
            principal,
            rights,
            flags: unsafe { flags(entry)? },
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut bytes = 2u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in entries {
            bytes.extend(tag.to_le_bytes());
            bytes.extend(permissions.to_le_bytes());
            bytes.extend(id.to_le_bytes());
        }
        bytes
    }
    fn token_acl(uid: u32) -> Vec<u8> {
        acl(&[
            (1, 6, u32::MAX),
            (2, 4, uid),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ])
    }
    fn mac_read(uid: u32) -> MacEntry {
        MacEntry {
            tag: 1,
            principal: Principal::User(uid),
            rights: MAC_READ,
            flags: 0,
        }
    }

    #[test]
    fn root_token_accepts_only_named_current_uid_read_acl_not_mode_0640_alone() {
        assert!(validate_posix(0, 501, 0o640, Some(&token_acl(501)), Object::Token).is_ok());
        assert!(validate_posix(0, 502, 0o640, Some(&token_acl(501)), Object::Token).is_err());
        assert!(validate_posix(0, 501, 0o640, None, Object::Token).is_err());
        assert!(validate_posix(0, 501, 0o600, None, Object::Token).is_err());
        assert!(validate_posix(999, 501, 0o640, Some(&token_acl(501)), Object::Token).is_err());
    }

    #[test]
    fn token_rejects_group_other_and_additional_uid_grants_even_when_masked() {
        for entries in [
            vec![
                (1, 6, u32::MAX),
                (2, 4, 501),
                (4, 4, u32::MAX),
                (16, 4, u32::MAX),
                (32, 0, u32::MAX),
            ],
            vec![
                (1, 6, u32::MAX),
                (2, 4, 501),
                (4, 0, u32::MAX),
                (16, 4, u32::MAX),
                (32, 4, u32::MAX),
            ],
            vec![
                (1, 6, u32::MAX),
                (2, 4, 501),
                (2, 2, 502),
                (4, 0, u32::MAX),
                (16, 4, u32::MAX),
                (32, 0, u32::MAX),
            ],
            vec![
                (1, 6, u32::MAX),
                (2, 6, 501),
                (4, 0, u32::MAX),
                (16, 4, u32::MAX),
                (32, 0, u32::MAX),
            ],
        ] {
            assert!(validate_posix(0, 501, 0o640, Some(&acl(&entries)), Object::Token).is_err());
        }
    }

    #[test]
    fn posix_acl_rejects_unknown_truncated_duplicate_and_mode_mismatched_data() {
        let mut version = token_acl(501);
        version[0] = 3;
        assert!(posix_entries(&version).is_err());
        assert!(posix_entries(&token_acl(501)[..43]).is_err());
        assert!(posix_entries(&acl(&[(64, 4, 501)])).is_err());
        assert!(posix_entries(&acl(&[(2, 8, 501)])).is_err());
        let duplicate = acl(&[
            (1, 6, u32::MAX),
            (2, 4, 501),
            (2, 4, 501),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ]);
        assert!(validate_posix(0, 501, 0o640, Some(&duplicate), Object::Token).is_err());
        assert!(validate_posix(0, 501, 0o600, Some(&token_acl(501)), Object::Token).is_err());
    }

    #[test]
    fn production_ancestors_reject_desktop_ownership_sticky_tmp_and_acl_write() {
        assert!(
            validate_posix(0, 501, 0o755, None, Object::Directory { production: true }).is_ok()
        );
        assert!(
            validate_posix(
                501,
                501,
                0o700,
                None,
                Object::Directory { production: true }
            )
            .is_err()
        );
        assert!(
            validate_posix(0, 501, 0o1777, None, Object::Directory { production: true }).is_err()
        );
        assert!(
            validate_posix(
                0,
                501,
                0o1777,
                None,
                Object::Directory { production: false }
            )
            .is_ok()
        );
        let directory = acl(&[
            (1, 7, u32::MAX),
            (2, 5, 501),
            (4, 0, u32::MAX),
            (16, 5, u32::MAX),
            (32, 0, u32::MAX),
        ]);
        assert!(
            validate_posix(
                0,
                501,
                0o750,
                Some(&directory),
                Object::Directory { production: true }
            )
            .is_ok()
        );
        let masked_write = acl(&[
            (1, 7, u32::MAX),
            (2, 7, 501),
            (4, 0, u32::MAX),
            (16, 5, u32::MAX),
            (32, 0, u32::MAX),
        ]);
        assert!(
            validate_posix(
                0,
                501,
                0o750,
                Some(&masked_write),
                Object::Directory { production: true }
            )
            .is_err()
        );
    }

    #[test]
    fn public_pin_allows_reads_but_no_untrusted_acl_write() {
        assert!(validate_posix(0, 501, 0o644, None, Object::Pin).is_ok());
        let masked_write = acl(&[
            (1, 6, u32::MAX),
            (2, 6, 502),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ]);
        assert!(validate_posix(0, 501, 0o640, Some(&masked_write), Object::Pin).is_err());
        assert!(validate_mac(0, 501, 0o644, &[mac_read(502)], Object::Pin).is_ok());
        assert!(
            validate_mac(
                0,
                501,
                0o600,
                &[MacEntry {
                    rights: MAC_READ | (1 << 12),
                    ..mac_read(502)
                }],
                Object::Pin
            )
            .is_err()
        );
    }

    #[test]
    fn darwin_token_requires_current_uid_readonly_and_inspects_extended_acl() {
        assert!(validate_mac(0, 501, 0o600, &[mac_read(501)], Object::Token).is_ok());
        assert!(validate_mac(0, 501, 0o600, &[], Object::Token).is_err());
        assert!(validate_mac(501, 501, 0o600, &[], Object::Token).is_ok());
        for entry in [
            mac_read(502),
            MacEntry {
                principal: Principal::Group(501),
                ..mac_read(501)
            },
            MacEntry {
                rights: MAC_READ | (1 << 12),
                ..mac_read(501)
            },
            MacEntry {
                rights: MAC_READ | (1 << 30),
                ..mac_read(501)
            },
            MacEntry {
                flags: 1 << 8,
                ..mac_read(501)
            },
            MacEntry {
                tag: 3,
                ..mac_read(501)
            },
        ] {
            assert!(validate_mac(0, 501, 0o600, &[entry], Object::Token).is_err());
        }
        assert!(
            validate_mac(
                0,
                501,
                0o600,
                &[mac_read(501), mac_read(501)],
                Object::Token
            )
            .is_err()
        );
    }

    #[test]
    fn darwin_directory_requires_service_owner_and_rejects_mutating_grants() {
        let read_search = MacEntry {
            rights: MAC_READ | MAC_SEARCH,
            ..mac_read(501)
        };
        assert!(
            validate_mac(
                0,
                501,
                0o700,
                &[read_search],
                Object::Directory { production: true }
            )
            .is_ok()
        );
        assert!(
            validate_mac(
                501,
                501,
                0o700,
                &[read_search],
                Object::Directory { production: true }
            )
            .is_err()
        );
        for bit in [2, 4, 5, 6, 8, 10, 12, 13] {
            assert!(
                validate_mac(
                    0,
                    501,
                    0o700,
                    &[MacEntry {
                        rights: read_search.rights | (1 << bit),
                        ..read_search
                    }],
                    Object::Directory { production: true }
                )
                .is_err()
            );
        }
        assert!(
            validate_mac(
                0,
                501,
                0o755,
                &[MacEntry {
                    tag: 2,
                    principal: Principal::Group(12),
                    rights: 1 << 4,
                    flags: 0
                }],
                Object::Directory { production: true }
            )
            .is_ok()
        );
    }

    #[test]
    fn darwin_zero_return_means_entry_not_end_and_unknown_errors_fail_closed() {
        assert!(mac_entry_available(0, None).unwrap());
        assert!(!mac_entry_available(-1, Some(22)).unwrap());
        assert!(mac_entry_available(-1, Some(5)).is_err());
        assert!(mac_entry_available(1, None).is_err());
    }
}
