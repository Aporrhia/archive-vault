use std::fs;

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::VaultConfig;
use crate::crypto::generate_archive_password;
use crate::input::secret::read_master_secret;
use crate::paths::vault_config_path;

#[derive(Debug, Parser)]
#[command(
    name = "archive-vault",
    version,
    author = "Aporrhia",
    about = "Deterministic password derivation tool"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialise a new vault
    Init,

    /// Derive a password for an archive
    Derive {
        /// Unique, case-sensitive identifier for the archive
        identifier: String,
    },

    /// Display information about the vault
    Info,
}

pub fn init() -> Result<(), Box<dyn std::error::Error>> {
    let path = vault_config_path().ok_or("Could not determine configuration directory")?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    VaultConfig::create(&path)?;

    println!("Vault initialized successfully.");
    println!("Configuration: {}", path.display());

    Ok(())
}

pub fn derive(identifier: &str) -> Result<(), Box<dyn std::error::Error>> {
    let path = vault_config_path().ok_or("Could not determine configuration directory")?;

    let config = VaultConfig::load(&path)
        .map_err(|e| format!("Could not load vault config (run `init` first?): {e}"))?;

    // Zeroizing wipes the secret when it goes out of scope, including on errors
    let secret = read_master_secret()?;

    let password = Zeroizing::new(generate_archive_password(
        secret.as_bytes(),
        config.salt(),
        identifier,
    )?);

    drop(secret);

    println!("{}", password.as_str());

    Ok(())
}

pub fn info() -> Result<(), Box<dyn std::error::Error>> {
    let path = vault_config_path().ok_or("Could not determine configuration directory")?;

    println!("Configuration: {}", path.display());

    if !path.exists() {
        println!("Status: not initialised (run `archive-vault init`)");
        return Ok(());
    }

    let config = VaultConfig::load(&path)?;

    // Short fingerprint lets users compare backups without printing the salt
    let digest = Sha256::digest(config.salt());

    println!("Status: initialised");
    println!("Salt fingerprint: {}", hex::encode(&digest[..8]));

    Ok(())
}
