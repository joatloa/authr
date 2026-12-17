use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;

use crate::crypto::AuthrCryptoError;

const ENCRYPTION_PREFIX: &str = "enc:v1:";
const ENCRYPTION_AAD: &[u8] = b"authr:encryption:v1";

pub(crate) fn hmac_sha256_hex(key: &[u8; 32], value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(value.as_bytes());

    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn encrypt_value(key: &[u8; 32], plaintext: &str) -> Result<String, AuthrCryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: ENCRYPTION_AAD,
            },
        )
        .map_err(|_| AuthrCryptoError::Encryption)?;

    let mut combined = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);

    Ok(format!(
        "{ENCRYPTION_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(combined)
    ))
}

pub(crate) fn decrypt_value(key: &[u8; 32], encrypted: &str) -> Result<String, AuthrCryptoError> {
    let encoded = encrypted
        .strip_prefix(ENCRYPTION_PREFIX)
        .ok_or(AuthrCryptoError::InvalidCiphertext)?;

    let combined = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AuthrCryptoError::InvalidCiphertext)?;

    // 12-byte nonce + 16-byte Poly1305 authentication tag.
    if combined.len() < 28 {
        return Err(AuthrCryptoError::InvalidCiphertext);
    }

    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let cipher = ChaCha20Poly1305::new(key.into());

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: ENCRYPTION_AAD,
            },
        )
        .map_err(|_| AuthrCryptoError::Decryption)?;

    String::from_utf8(plaintext).map_err(|_| AuthrCryptoError::Decryption)
}
