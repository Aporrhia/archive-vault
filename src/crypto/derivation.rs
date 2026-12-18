use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const ARCHIVE_KEY_LENGTH: usize = 32;
pub const MAX_IDENTIFIER_LENGTH: usize = 256;

const DERIVATION_CONTEXT: &[u8] = b"archive-vault/archive-key/v1\0";

#[derive(Debug, Error)]
pub enum DerivationError {
    #[error("Archive identifier cannot be empty")]
    EmptyIdentifier,

    #[error("Archive identifier exceeds maximum length")]
    IdentifierTooLong,

    #[error("HKDF expansion failed")]
    ExpansionFailed,
}

/// Derivation of an unique 256-bit key for an archive
///
/// Same output for identical master secret and identifier
pub fn derive_archive_key(
    master_key: &[u8; 32],
    identifier: &str,
) -> Result<[u8; ARCHIVE_KEY_LENGTH], DerivationError> {
    if identifier.is_empty() {
        return Err(DerivationError::EmptyIdentifier);
    }

    if identifier.len() > MAX_IDENTIFIER_LENGTH {
        return Err(DerivationError::IdentifierTooLong);
    }

    // Init HKDF by using the high-entropy master key
    // Salt is None, because the master key is already high-entropy and unique
    let hkdf = Hkdf::<Sha256>::new(None, master_key);

    // Domain separateed derivation context
    // Zeroizing wipes the buffer on every exit path
    let mut info = Zeroizing::new(Vec::with_capacity(
        DERIVATION_CONTEXT.len() + identifier.len(),
    ));

    info.extend_from_slice(DERIVATION_CONTEXT);
    info.extend_from_slice(identifier.as_bytes());

    let mut archive_key = [0u8; ARCHIVE_KEY_LENGTH];

    // Derive specific key for an archive
    if hkdf.expand(&info, &mut archive_key).is_err() {
        archive_key.zeroize();
        return Err(DerivationError::ExpansionFailed);
    }

    Ok(archive_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5869, Appendix A.1 (HKDF-SHA256)
    #[test]
    fn hkdf_sha256_matches_rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();

        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hkdf.expand(&info, &mut okm).unwrap();

        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    // RFC 5869, Appendix A.3 (zero-length salt and info, as used in this module)
    #[test]
    fn hkdf_sha256_matches_rfc5869_test_case_3() {
        let ikm = [0x0bu8; 22];

        let hkdf = Hkdf::<Sha256>::new(None, &ikm);
        let mut okm = [0u8; 42];
        hkdf.expand(&[], &mut okm).unwrap();

        assert_eq!(
            hex::encode(okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    // Vector computed independently (HMAC-SHA256 extract with zero salt, then expand)
    #[test]
    fn derive_archive_key_matches_known_vector() {
        let key = derive_archive_key(&[42u8; 32], "photos-2026").unwrap();

        assert_eq!(
            hex::encode(key),
            "ed544a40927abcddae00597b5de26de3560f9e2ac214c159f8f98432e0deed9c"
        );
    }

    #[test]
    fn same_inputs_produce_same_key() {
        let master_key = [42u8; 32];

        let key1 = derive_archive_key(&master_key, "photos-2026").unwrap();

        let key2 = derive_archive_key(&master_key, "photos-2026").unwrap();

        assert_eq!(key1, key2);
    }

    #[test]
    fn different_identifiers_produce_different_keys() {
        let master_key = [42u8; 32];

        let key1 = derive_archive_key(&master_key, "photos-2026").unwrap();

        let key2 = derive_archive_key(&master_key, "documents-2026").unwrap();

        assert_ne!(key1, key2);
    }

    #[test]
    fn different_master_keys_produce_different_keys() {
        let master_key1 = [42u8; 32];
        let master_key2 = [43u8; 32];

        let key1 = derive_archive_key(&master_key1, "photos-2026").unwrap();

        let key2 = derive_archive_key(&master_key2, "photos-2026").unwrap();

        assert_ne!(key1, key2);
    }

    #[test]
    fn rejects_empty_identifier() {
        let master_key = [42u8; 32];

        let result = derive_archive_key(&master_key, "");

        assert!(matches!(result, Err(DerivationError::EmptyIdentifier)));
    }

    #[test]
    fn rejects_oversized_identifier() {
        let master_key = [42u8; 32];
        let identifier = "a".repeat(MAX_IDENTIFIER_LENGTH + 1);

        let result = derive_archive_key(&master_key, &identifier);

        assert!(matches!(result, Err(DerivationError::IdentifierTooLong)));
    }

    #[test]
    fn produces_256_bit_key() {
        let master_key = [42u8; 32];

        let key = derive_archive_key(&master_key, "photos-2026").unwrap();

        assert_eq!(key.len(), 32);
    }

    #[test]
    fn identifiers_are_case_sensitive() {
        let master_key = [42u8; 32];

        let key1 = derive_archive_key(&master_key, "Photos-2026").unwrap();

        let key2 = derive_archive_key(&master_key, "photos-2026").unwrap();

        assert_ne!(key1, key2);
    }
}
