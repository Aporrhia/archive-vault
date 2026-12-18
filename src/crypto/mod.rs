pub mod derivation;
pub mod encoding;
pub mod master_key;

use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error(transparent)]
    MasterKeyError(#[from] master_key::MasterKeyError),

    #[error(transparent)]
    Derivation(#[from] derivation::DerivationError),
}

/// Generating deterministic password for an archive
///
/// Same output for identical master secret, salt and identifier
pub fn generate_archive_password(
    secret: &[u8],
    salt: &[u8; master_key::SALT_LENGTH],
    identifier: &str,
) -> Result<String, CryptoError> {
    let mut master_key = master_key::derive_master_key(secret, salt)?;

    let result = derivation::derive_archive_key(&master_key, identifier);

    master_key.zeroize();

    let mut archive_key = result?;

    let password = encoding::encode_password(&archive_key);

    encoding::clear_key(&mut archive_key);

    Ok(password)
}
