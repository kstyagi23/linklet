mod bridge;
mod protected_file;
#[cfg(any(unix, test))]
mod unix_permissions;

pub fn run() -> tauri::Result<()> {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            bridge::linklet_status,
            bridge::linklet_login,
            bridge::linklet_logout,
            bridge::linklet_enroll,
            bridge::linklet_catalog,
            bridge::linklet_select,
            bridge::linklet_disconnect,
            bridge::linklet_diagnostics,
        ])
        .run(tauri::generate_context!())
}
