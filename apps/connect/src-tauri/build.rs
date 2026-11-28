fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(&[
                "linklet_status",
                "linklet_login",
                "linklet_logout",
                "linklet_enroll",
                "linklet_catalog",
                "linklet_select",
                "linklet_disconnect",
                "linklet_diagnostics",
            ]))
            .windows_attributes(
                tauri_build::WindowsAttributes::new()
                    .app_manifest(include_str!("windows.manifest")),
            ),
    )
    .expect("Tauri build configuration must be valid");
}
