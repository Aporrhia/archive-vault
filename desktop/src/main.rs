#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{fs, io, path::Path};

use archive_vault::{
    config::VaultConfig, crypto::generate_archive_password, paths::vault_config_path,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultStatus {
    path: String,
    initialized: bool,
    fingerprint: Option<String>,
    version: &'static str,
}

fn config_path() -> Result<std::path::PathBuf, String> {
    vault_config_path().ok_or_else(|| "Could not determine configuration directory".to_owned())
}

fn status_at(path: &Path) -> Result<VaultStatus, String> {
    let config = match VaultConfig::load(path) {
        Ok(config) => config,
        Err(archive_vault::config::ConfigError::Io(error))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(VaultStatus {
                path: path.display().to_string(),
                initialized: false,
                fingerprint: None,
                version: env!("CARGO_PKG_VERSION"),
            });
        }
        Err(error) => return Err(format!("Could not load vault configuration: {error}")),
    };

    let digest = Sha256::digest(config.salt());
    Ok(VaultStatus {
        path: path.display().to_string(),
        initialized: true,
        fingerprint: Some(hex::encode(&digest[..8])),
        version: env!("CARGO_PKG_VERSION"),
    })
}

fn initialize_at(path: &Path) -> Result<VaultStatus, String> {
    let parent = path
        .parent()
        .ok_or("Configuration path has no parent directory")?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create configuration directory: {error}"))?;
    VaultConfig::create(path).map_err(|error| format!("Could not initialize vault: {error}"))?;
    status_at(path)
}

fn derive_at(path: &Path, secret: &[u8], identifier: &str) -> Result<String, String> {
    let config = VaultConfig::load(path)
        .map_err(|error| format!("Could not load vault configuration: {error}"))?;
    generate_archive_password(secret, config.salt(), identifier).map_err(|error| error.to_string())
}

#[tauri::command]
fn vault_status() -> Result<VaultStatus, String> {
    status_at(&config_path()?)
}

#[tauri::command]
fn initialize_vault() -> Result<VaultStatus, String> {
    initialize_at(&config_path()?)
}

#[tauri::command]
async fn derive_password(secret: String, identifier: String) -> Result<String, String> {
    let secret = Zeroizing::new(secret);
    tauri::async_runtime::spawn_blocking(move || {
        derive_at(&config_path()?, secret.as_bytes(), &identifier)
    })
    .await
    .map_err(|error| format!("Derivation task failed: {error}"))?
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            vault_status,
            initialize_vault,
            derive_password
        ])
        .run(tauri::generate_context!())
        .expect("Failed to start Archive Vault");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path() -> std::path::PathBuf {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "archive-vault-desktop-{}-{timestamp}-{}.toml",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn initializes_once_and_reports_fingerprint() {
        let path = test_path();
        assert!(!status_at(&path).unwrap().initialized);

        let created = initialize_at(&path).unwrap();
        assert!(created.initialized);
        assert_eq!(created.fingerprint.as_ref().unwrap().len(), 16);
        assert!(initialize_at(&path).is_err());
        assert_eq!(created.fingerprint, status_at(&path).unwrap().fingerprint);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn derives_the_same_password_as_the_shared_library() {
        let path = test_path();
        let config = VaultConfig::create(&path).unwrap();
        let secret = b"example master secret long enough for this test";
        let expected = generate_archive_password(secret, config.salt(), "photos").unwrap();
        assert_eq!(derive_at(&path, secret, "photos").unwrap(), expected);
        assert!(derive_at(&path, b"short", "photos").is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalid_config_is_not_reported_as_uninitialized() {
        let path = test_path();
        fs::write(&path, "invalid config").unwrap();
        assert!(status_at(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
