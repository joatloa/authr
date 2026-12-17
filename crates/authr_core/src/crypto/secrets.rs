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

/// HMAC-SHA256 message authentication code type.
///
/// Used internally with the session and signing subkeys in [`AuthrSecrets`]
/// to produce keyed, deterministic token hashes. It is intentionally not
/// re-exported from the public module API.
pub type HmacSha256 = Hmac<Sha256>;

/// Version prefix (`enc:v1:`) placed before the base64 payload produced by
/// [`AuthrSecrets::encrypt`].
///
/// This constant lives in a private module and is not part of the public
/// re-exports of `authr_core::crypto`; the encrypted format is documented on
/// [`AuthrSecrets::encrypt`].
pub const ENCRYPTION_PREFIX: &str = "enc:v1:";

/// Associated authenticated data bound into every ChaCha20-Poly1305 value.
///
/// The value `b"authr:encryption:v1"` is passed as AAD on both encryption and
/// decryption, tying ciphertexts to this format and version. This constant is
/// internal to the private `secrets` module.
pub const ENCRYPTION_AAD: &[u8] = b"authr:encryption:v1";

/// Derived cryptographic keys used by Authr.
///
/// All three keys are 32-byte HKDF-SHA256 outputs derived from the global
/// application secret by [`new`](Self::new). The keys are independent: token
/// hashing, verification-identifier hashing, and encryption use separate key
/// material, so exposing one operation does not expose the others.
///
/// The `Debug` implementation redacts every key. The fields are public so
/// callers that need to integrate with storage or external components can
/// access them, but they should be treated as sensitive key material and must
/// not be logged or persisted in plaintext. Cloning the value copies the raw
/// key bytes.
#[derive(Clone)]
pub struct AuthrSecrets {
    /// HMAC-SHA256 key used by [`hash_session_token`](Self::hash_session_token).
    pub session: [u8; 32],
    /// ChaCha20-Poly1305 key used by [`encrypt`](Self::encrypt) and
    /// [`decrypt`](Self::decrypt).
    pub encryption: [u8; 32],
    /// HMAC-SHA256 key used by
    /// [`hash_verification_identifier`](Self::hash_verification_identifier).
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
    /// Derives the three subkeys from the application's global secret.
    ///
    /// HKDF-SHA256 is used with the salt `authr` and the secret bytes as input
    /// keying material. Three 32-byte keys are expanded with the distinct
    /// info labels `session`, `encryption`, and `signing`. Derivation is
    /// deterministic: the same secret always produces the same keys, and any
    /// change to the secret changes all three keys.
    ///
    /// This constructor enforces no minimum secret length so it can be used
    /// directly in tests and lower-level integrations. Normal Authr
    /// initialization validates `AuthrConfig::secret` (at least 32 bytes)
    /// before deriving secrets.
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
    ///
    /// The `session` subkey is used as the HMAC key and the result is encoded
    /// as 64 lowercase hexadecimal characters. The hash is deterministic for
    /// the same key and token; store the hash instead of the raw token. A
    /// different key (from a different application secret) produces a
    /// different hash for the same token.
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
    ///
    /// Uses the `signing` subkey with HMAC-SHA256 and returns 64 lowercase
    /// hexadecimal characters. The same input always yields the same hash for
    /// a given key; changing the application secret invalidates stored hashes.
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
    ///
    /// A random 12-byte nonce is generated from the operating system RNG for
    /// each call. The ciphertext and authentication tag are authenticated with
    /// the associated data `authr:encryption:v1`. The returned string is the
    /// prefix `enc:v1:` followed by URL-safe, unpadded base64 of
    /// `nonce || ciphertext || tag`.
    ///
    /// Each call uses a new random nonce, so encrypting the same plaintext
    /// twice normally produces different strings. The output embeds everything
    /// needed to decrypt except the derived encryption key.
    ///
    /// # Errors
    ///
    /// Returns [`AuthrCryptoError::Encryption`] if the AEAD implementation
    /// fails to encrypt (for example, if the plaintext exceeds the cipher's
    /// maximum message length). Random nonce generation is infallible.
    ///
    /// # Example
    ///
    /// ```
    /// use authr_core::crypto::AuthrSecrets;
    ///
    /// let secrets = AuthrSecrets::new("an-application-secret-of-at-least-32-bytes");
    /// let encrypted = secrets.encrypt("sensitive value")?;
    ///
    /// assert!(encrypted.starts_with("enc:v1:"));
    /// assert_ne!(encrypted, "sensitive value");
    /// assert_eq!(secrets.decrypt(&encrypted)?, "sensitive value");
    /// # Ok::<(), authr_core::crypto::AuthrCryptoError>(())
    /// ```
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
    /// Returns `Ok(None)` when the input is `None`; otherwise delegates to
    /// [`encrypt`](Self::encrypt) and returns `Ok(Some(ciphertext))`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthrCryptoError::Encryption`] under the same conditions as
    /// [`encrypt`](Self::encrypt).
    pub fn encrypt_optional(
        &self,
        plaintext: Option<&str>,
    ) -> Result<Option<String>, AuthrCryptoError> {
        plaintext.map(|value| self.encrypt(value)).transpose()
    }

    /// Decrypts a value previously encrypted with [`encrypt`](Self::encrypt).
    ///
    /// The input must start with `enc:v1:`. The payload is base64-decoded and
    /// split into a 12-byte nonce and the remaining ciphertext plus tag; the
    /// payload must be at least 28 bytes long. Authentication is checked with
    /// the associated data `authr:encryption:v1`, and the decrypted bytes must
    /// be valid UTF-8.
    ///
    /// # Errors
    ///
    /// - [`AuthrCryptoError::InvalidCiphertext`] when the prefix is missing,
    ///   the base64 payload is invalid, or the decoded payload is shorter than
    ///   28 bytes;
    /// - [`AuthrCryptoError::Decryption`] when AEAD authentication or
    ///   decryption fails (wrong key, modified data, or wrong associated data)
    ///   or the plaintext is not valid UTF-8.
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
    /// Returns `Ok(None)` when the input is `None`; otherwise delegates to
    /// [`decrypt`](Self::decrypt) and returns `Ok(Some(plaintext))`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthrCryptoError::InvalidCiphertext`] or
    /// [`AuthrCryptoError::Decryption`] under the same conditions as
    /// [`decrypt`](Self::decrypt).
    pub fn decrypt_optional(
        &self,
        encrypted: Option<&str>,
    ) -> Result<Option<String>, AuthrCryptoError> {
        encrypted.map(|value| self.decrypt(value)).transpose()
    }
}
