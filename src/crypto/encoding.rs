use zeroize::Zeroize;

#[derive(Debug, thiserror::Error)]
pub enum EncodingError {
    #[error("Password encoding failed")]
    EncodingFailed,
}

/// Converting 32-byte archive key into a 64-character hexadecimal string
pub fn encode_password(key: &[u8; 32]) -> String {
    hex::encode(key)
}

/// Clearing derived key from memory
pub fn clear_key(key: &mut [u8; 32]) {
    key.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_64_character_password() {
        let key = [42u8; 32];

        let password = encode_password(&key);

        assert_eq!(password.len(), 64);
    }

    #[test]
    fn produces_only_hexadecimal_characters() {
        let key = [42u8; 32];

        let password = encode_password(&key);

        assert!(password.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn encoding_is_deterministic() {
        let key = [42u8; 32];

        let password1 = encode_password(&key);
        let password2 = encode_password(&key);

        assert_eq!(password1, password2);
    }

    #[test]
    fn known_encoding_is_correct() {
        let key = [0xABu8; 32];

        let password = encode_password(&key);

        assert_eq!(password, "ab".repeat(32));
    }

    #[test]
    fn encodes_zero_key_correctly() {
        let key = [0u8; 32];

        let password = encode_password(&key);

        assert_eq!(password, "00".repeat(32));
    }
}
