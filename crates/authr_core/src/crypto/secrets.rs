use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;

use crate::crypto::AuthrCryptoError;

pub type HmacSha256 = Hmac<Sha256>;

pub const ENCRYPTION_PREFIX: &str = "enc:v1:";
pub const ENCRYPTION_AAD: &[u8] = b"authr:encryption:v1";

#[derive(Clone)]
pub struct AuthrSecrets {
    pub session: [u8; 32],
    pub encryption: [u8; 32],
    pub signing: [u8; 32],
}

impl fmt::Debug for AuthrSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthrSecrets")
            .field("session", &"[REDACTED]")
            .field("encryption", &"[REDACTED]")
            .field("signing", &"[REDACTED]")
            .finish()
    }
}

impl AuthrSecrets {
    pub fn new(secret: &str) -> Self {
        let hkdf = Hkdf::<Sha256>::new(Some(b"authr"), secret.as_bytes());

        let mut session = [0u8; 32];
        let mut encryption = [0u8; 32];
        let mut signing = [0u8; 32];

        hkdf.expand(b"session", &mut session)
            .expect("32 bytes is a valid HKDF output length");

        hkdf.expand(b"encryption", &mut encryption)
            .expect("32 bytes is a valid HKDF output length");

        hkdf.expand(b"signing", &mut signing)
            .expect("32 bytes is a valid HKDF output length");

        Self {
            session,
            encryption,
            signing,
        }
    }

    // -------------------- Hashing --------------------

    /// Hashes a session token using HMAC-SHA256.
    pub fn hash_session_token(&self, token: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.session).expect("HMAC accepts keys of any length");

        mac.update(token.as_bytes());

        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Hashes a verification identifier using a separate signing key.
    pub fn hash_verification_identifier(&self, identifier: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.signing).expect("HMAC accepts keys of any length");

        mac.update(identifier.as_bytes());

        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    // -------------------- Encryption --------------------

    /// Encrypts a value using ChaCha20-Poly1305.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, AuthrCryptoError> {
        let cipher = ChaCha20Poly1305::new((&self.encryption).into());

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

    /// Encrypts an optional value using ChaCha20-Poly1305.
    ///
    /// Returns `None` when the input is `None`.
    pub fn encrypt_optional(
        &self,
        plaintext: Option<&str>,
    ) -> Result<Option<String>, AuthrCryptoError> {
        plaintext.map(|value| self.encrypt(value)).transpose()
    }

    /// Decrypts a value previously encrypted with `encrypt`.
    pub fn decrypt(&self, encrypted: &str) -> Result<String, AuthrCryptoError> {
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

        let cipher = ChaCha20Poly1305::new((&self.encryption).into());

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

    /// Decrypts an optional value previously encrypted with `encrypt`.
    ///
    /// Returns `None` when the input is `None`.
    pub fn decrypt_optional(
        &self,
        encrypted: Option<&str>,
    ) -> Result<Option<String>, AuthrCryptoError> {
        encrypted.map(|value| self.decrypt(value)).transpose()
    }
}
