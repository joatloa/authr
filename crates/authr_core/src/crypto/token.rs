use rand::{RngCore, rngs::OsRng};

/// One-shot random token generation.
///
/// [`generate_random_token`] returns 32 bytes from the operating system's
/// cryptographically secure random number generator encoded as a
/// 64-character lowercase hexadecimal string.
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);

    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
