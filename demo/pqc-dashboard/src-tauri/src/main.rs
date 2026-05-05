// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::process::Stdio;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, State};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use chrono::Local;

struct AppState {
    tunnel_child: Mutex<Option<Child>>,
    key_server_child: Mutex<Option<std::process::Child>>,
}

#[derive(Clone, Serialize)]
struct LogLine {
    line: String,
    timestamp: String,
}

#[tauri::command]
async fn start_tunnel(role: String, app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let script_name = if role == "server" {
        "setup_server.sh"
    } else {
        "setup_client_wsl.sh"
    };

    let script_path = format!("../../{}", script_name);

    let mut child = Command::new("bash")
        .arg(script_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped()) // Capture stderr too
        .spawn()
        .map_err(|e| format!("Failed to spawn tunnel: {}", e))?;

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    
    let app_clone = app.clone();
    
    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let log = LogLine {
                line: line.clone(),
                timestamp: Local::now().format("%H:%M:%S%.3f").to_string(),
            };
            let _ = app_clone.emit("pqc://log", log);
            
            if line.contains("Handshake complete") {
                let _ = app_clone.emit("pqc://status", "connected");
            }
        }
        
        // When stdout ends, child probably exited
        let _ = app_clone.emit("pqc://status", "disconnected");
        let _ = app_clone.emit("pqc://log", LogLine {
            line: "[Dashboard] Tunnel process exited unexpectedly".to_string(),
            timestamp: Local::now().format("%H:%M:%S%.3f").to_string(),
        });
    });
    
    let app_clone2 = app.clone();
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let log = LogLine {
                line: format!("Error: {}", line),
                timestamp: Local::now().format("%H:%M:%S%.3f").to_string(),
            };
            let _ = app_clone2.emit("pqc://log", log);
        }
    });

    let mut tunnel_child = state.tunnel_child.lock().unwrap();
    *tunnel_child = Some(child);

    Ok(())
}

#[tauri::command]
async fn stop_tunnel(state: State<'_, AppState>, app: AppHandle) -> Result<(), String> {
    let child = {
        let mut tunnel_child = state.tunnel_child.lock().unwrap();
        tunnel_child.take()
    };

    if let Some(mut c) = child {
        let _ = c.kill().await;
    }

    let _ = std::process::Command::new("sudo")
        .args(["ip", "link", "delete", "tun-pqc"])
        .output();

    let _ = app.emit("pqc://status", "disconnected");

    Ok(())
}

#[tauri::command]
async fn run_benchmark() -> Result<String, String> {
    let output = std::process::Command::new("go")
        .args(["test", "-run=^$", "-bench=BenchmarkPQCHandshake", "-benchtime=100x", "pqvpn/wireguard-go/device"])
        .current_dir("../../")
        .output()
        .map_err(|e| format!("Failed to run benchmark: {}", e))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

#[tauri::command]
async fn get_tunnel_status() -> String {
    let output = std::process::Command::new("ip")
        .args(["link", "show", "tun-pqc"])
        .output();

    if let Ok(output) = output {
        if output.status.success() {
            return "connected".to_string();
        }
    }
    "disconnected".to_string()
}

#[tauri::command]
async fn get_eth0_ip() -> String {
    let output = std::process::Command::new("sh")
        .args(["-c", "ip addr show eth0 | grep 'inet ' | awk '{print $2}' | cut -d/ -f1"])
        .output();
        
    if let Ok(output) = output {
        if output.status.success() {
            return String::from_utf8_lossy(&output.stdout).trim().to_string();
        }
    }
    "".to_string()
}

#[tauri::command]
async fn get_local_keys() -> Result<std::collections::HashMap<String, String>, String> {
    let mut keys = std::collections::HashMap::new();
    let paths = [
        ("kyber", "../../keys/client_kyber.pub"),
        ("dilithium", "../../keys/client_dilithium.pub"),
        ("server_kyber", "../../keys/server_kyber.pub"),
        ("server_dilithium", "../../keys/server_dilithium.pub"),
    ];

    for (name, path) in paths {
        if let Ok(content) = std::fs::read_to_string(path) {
            keys.insert(name.to_string(), content.trim().to_string());
        }
    }
    Ok(keys)
}

#[tauri::command]
async fn add_peer(kyber_pub: String, dilithium_pub: String, allowed_ip: String) -> Result<(), String> {
    let output = std::process::Command::new("bash")
        .args(["../../add_peer.sh", &kyber_pub, &dilithium_pub, &allowed_ip])
        .output()
        .map_err(|e| format!("Failed to add peer: {}", e))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

#[tauri::command]
async fn fetch_remote_keys(remote_ip: String) -> Result<(), String> {
    let output = std::process::Command::new("bash")
        .args(["../../exchange_keys.sh", "--fetch", &remote_ip])
        .output()
        .map_err(|e| format!("Failed to fetch keys: {}", e))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

#[tauri::command]
async fn start_key_server(state: State<'_, AppState>) -> Result<(), String> {
    let child = std::process::Command::new("bash")
        .args(["../../exchange_keys.sh", "--serve"])
        .spawn()
        .map_err(|e| format!("Failed to start key server: {}", e))?;

    let mut key_server_child = state.key_server_child.lock().unwrap();
    *key_server_child = Some(child);
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(AppState {
            tunnel_child: Mutex::new(None),
            key_server_child: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            start_tunnel,
            stop_tunnel,
            run_benchmark,
            get_tunnel_status,
            get_eth0_ip,
            get_local_keys,
            add_peer,
            fetch_remote_keys,
            start_key_server
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
