use rand::{RngCore, rngs::OsRng};

/// Generates a cryptographically secure random token. (64-character hexadecimal string)
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);

    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
