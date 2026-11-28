use linklet_connect::permissions::{linux_read_acl, validate_linux_read_acl};

#[test]
fn ipc_acl_grants_only_one_named_user_read_not_group_or_other_write() {
    let acl = linux_read_acl(1001, false);
    validate_linux_read_acl(&acl, 1001, false).unwrap();
    assert!(validate_linux_read_acl(&acl, 1002, false).is_err());
    validate_linux_read_acl(&acl, 0, true).unwrap();
    let mut write = acl.clone();
    write[14] = 6;
    assert!(validate_linux_read_acl(&write, 1001, false).is_err());
    let mut group = acl.clone();
    group[22] = 4;
    assert!(validate_linux_read_acl(&group, 1001, false).is_err());
}

#[test]
#[cfg(unix)]
fn permission_updates_target_open_file_not_a_replaced_symlink_path() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("temporary");
    let kept = temp.path().join("kept");
    let target = temp.path().join("target");
    std::fs::write(&original, b"private").unwrap();
    std::fs::write(&target, b"untouched").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&original)
        .unwrap();
    std::fs::rename(&original, &kept).unwrap();
    symlink(&target, &original).unwrap();
    linklet_connect::permissions::protect(
        &file,
        &linklet_connect::store::current_principal().unwrap(),
        None,
        false,
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o644
    );
}
