#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if linklet_connect_ui_lib::run().is_err() {
        eprintln!("Linklet Connect could not start its desktop window.");
        std::process::exit(1);
    }
}
