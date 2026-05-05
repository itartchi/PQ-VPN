// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // This run function is not currently used as main.rs defines its own tauri::Builder.
    // However, it's kept here to satisfy the [lib] requirement in Cargo.toml.
}
