use argon2::{Algorithm, Argon2, Params, Version};

use thiserror::Error;
use zeroize::Zeroize;

pub const SALT_LENGTH: usize = 16;
pub const MASTER_KEY_LENGTH: usize = 32;
pub const MIN_MASTER_SECRET_LENGTH: usize = 32;

// Config of Argon2id
const MEMORY_COST: u32 = 256 * 1024; // 256 MiB
const ITERATIONS: u32 = 3;
const PARALLELISM: u32 = 1;

#[derive(Debug, Error)]
pub enum MasterKeyError {
    #[error("Master key cannot be null")]
    EmptySecret,

    #[error("Master secret must be at least {MIN_MASTER_SECRET_LENGTH} bytes")]
    SecretTooShort,

    #[error("Argon2 parameter config failed: {0}")]
    InvalidParameters(String),

    #[error("Derivation of master key failed: {0}")]
    DerivationFailed(String),
}

/// Derivation of 256-bit master key from a master secret and salt
///
/// Same output for identical master secret and salt
pub fn derive_master_key(
    secret: &[u8],
    salt: &[u8; SALT_LENGTH],
) -> Result<[u8; MASTER_KEY_LENGTH], MasterKeyError> {
    if secret.is_empty() {
        return Err(MasterKeyError::EmptySecret);
    }
    if secret.len() < MIN_MASTER_SECRET_LENGTH {
        return Err(MasterKeyError::SecretTooShort);
    }

    // Argon2 config
    let params = Params::new(
        MEMORY_COST,
        ITERATIONS,
        PARALLELISM,
        Some(MASTER_KEY_LENGTH),
    )
    .map_err(|e| MasterKeyError::InvalidParameters(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut master_key = [0u8; MASTER_KEY_LENGTH];

    if let Err(error) = argon2.hash_password_into(secret, salt, &mut master_key) {
        master_key.zeroize();
        return Err(MasterKeyError::DerivationFailed(error.to_string()));
    }

    Ok(master_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_inputs_produce_same_key() {
        let secret = b"correct-horse-battery-staple-example-2026";
        let salt = [42u8; SALT_LENGTH];

        let key1 = derive_master_key(secret, &salt).unwrap();
        let key2 = derive_master_key(secret, &salt).unwrap();

        assert_eq!(key1, key2);
    }

    #[test]
    fn different_secrets_produce_different_keys() {
        let salt = [42u8; SALT_LENGTH];

        let key1 = derive_master_key(b"secret-one-long-enough-for-the-minimum", &salt).unwrap();

        let key2 = derive_master_key(b"secret-two-long-enough-for-the-minimum", &salt).unwrap();

        assert_ne!(key1, key2);
    }

    #[test]
    fn different_salts_produce_different_keys() {
        let secret = b"correct-horse-battery-staple-example-2026";

        let salt1 = [42u8; SALT_LENGTH];
        let salt2 = [43u8; SALT_LENGTH];

        let key1 = derive_master_key(secret, &salt1).unwrap();
        let key2 = derive_master_key(secret, &salt2).unwrap();

        assert_ne!(key1, key2);
    }

    #[test]
    fn rejects_empty_secret() {
        let salt = [42u8; SALT_LENGTH];

        let result = derive_master_key(b"", &salt);

        assert!(matches!(result, Err(MasterKeyError::EmptySecret)));
    }

    #[test]
    fn rejects_secret_shorter_than_minimum() {
        let salt = [42u8; SALT_LENGTH];
        let secret = [b'x'; MIN_MASTER_SECRET_LENGTH - 1];

        assert!(matches!(
            derive_master_key(&secret, &salt),
            Err(MasterKeyError::SecretTooShort)
        ));
    }

    #[test]
    fn accepts_secret_at_minimum_length() {
        let salt = [42u8; SALT_LENGTH];
        let secret = [b'x'; MIN_MASTER_SECRET_LENGTH];

        assert!(derive_master_key(&secret, &salt).is_ok());
    }

    #[test]
    fn produces_256_bit_key() {
        let secret = b"correct-horse-battery-staple-example-2026";
        let salt = [42u8; SALT_LENGTH];

        let key = derive_master_key(secret, &salt).unwrap();

        assert_eq!(key.len(), 32);
    }

    #[test]
    fn matches_rfc9106_argon2id_test_vector() {
        use argon2::ParamsBuilder;

        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let associated_data = [0x04u8; 12];

        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&associated_data).unwrap())
            .build()
            .unwrap();

        let argon2 =
            Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();

        let mut output = [0u8; 32];

        argon2
            .hash_password_into(&password, &salt, &mut output)
            .unwrap();

        let expected = hex::decode(
            "0d640df58d78766c08c037a34a8b53c9\
            d01ef0452d75b65eb52520e96b01e659"
                .replace(char::is_whitespace, ""),
        )
        .unwrap();

        assert_eq!(output.as_slice(), expected.as_slice());
    }
}
