use std::io;

use zeroize::Zeroizing;

/// Reads the master secret without echo; the buffer is wiped on drop
pub fn read_master_secret() -> Result<Zeroizing<String>, io::Error> {
    rpassword::prompt_password("Enter master secret (at least 32 bytes; use 6-7 random words): ")
        .map(Zeroizing::new)
}
