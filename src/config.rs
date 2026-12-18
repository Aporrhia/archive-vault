use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use thiserror::Error;

use crate::crypto::master_key::SALT_LENGTH;

const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("File operation failed: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("could not serialize configuration: {0}")]
    Serialization(#[from] toml::ser::Error),

    #[error("Unsupported configuration version: {0}")]
    UnsupportedVersion(u32),

    #[error("Invalid salt encoding")]
    InvalidSaltEncoding,

    #[error("Invalid salt length")]
    InvalidSaltLength,
}

#[derive(Debug, Deserialize, Serialize)]
struct ConfigFile {
    version: u32,
    salt: String,
}

#[derive(Debug)]
pub struct VaultConfig {
    salt: [u8; SALT_LENGTH],
}

impl VaultConfig {
    /// Generating new salt and creating config file
    /// no overwrites for existing files
    pub fn create(path: &Path) -> Result<Self, ConfigError> {
        let mut salt = [0u8; SALT_LENGTH];
        OsRng.fill_bytes(&mut salt);

        let config = ConfigFile {
            version: CONFIG_VERSION,
            salt: hex::encode(salt),
        };

        let contents = toml::to_string_pretty(&config)?;

        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;

        file.write_all(contents.as_bytes())?;
        file.flush()?;

        Ok(Self { salt })
    }

    /// Loading existing vault config
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path)?;
        let config: ConfigFile = toml::from_str(&contents)?;

        if config.version != CONFIG_VERSION {
            return Err(ConfigError::UnsupportedVersion(config.version));
        }

        let decoded = hex::decode(&config.salt).map_err(|_| ConfigError::InvalidSaltEncoding)?;

        let salt: [u8; SALT_LENGTH] = decoded
            .try_into()
            .map_err(|_| ConfigError::InvalidSaltLength)?;

        Ok(Self { salt })
    }

    pub fn salt(&self) -> &[u8; SALT_LENGTH] {
        &self.salt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path() -> std::path::PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "archive-vault-test-{}-{timestamp}.toml",
            std::process::id()
        ))
    }

    #[test]
    fn creates_and_loads_same_salt() {
        let path = test_path();

        let created = VaultConfig::create(&path).unwrap();
        let loaded = VaultConfig::load(&path).unwrap();

        assert_eq!(created.salt(), loaded.salt());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn generated_salt_has_correct_length() {
        let path = test_path();

        let config = VaultConfig::create(&path).unwrap();

        assert_eq!(config.salt().len(), SALT_LENGTH);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn does_not_overwrite_existing_config() {
        let path = test_path();

        let first = VaultConfig::create(&path).unwrap();
        let second = VaultConfig::create(&path);

        assert!(second.is_err());

        let loaded = VaultConfig::load(&path).unwrap();
        assert_eq!(first.salt(), loaded.salt());

        fs::remove_file(path).unwrap();
    }
}
