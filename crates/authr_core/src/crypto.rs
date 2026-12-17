//! Cryptographic primitives and the configurable cryptographic provider.
//!
//! This module provides the cryptographic operations used throughout Authr,
//! including password hashing, token generation and verification, and
//! authenticated encryption.
//!
//! [`AuthrCrypto`] centralizes these operations and provides built-in
//! implementations that can be customized through
//! [`AuthrCryptoConfig`] on the [`Authr`](crate::Authr) builder. Custom
//! implementations can replace individual operation pairs while retaining
//! the defaults for the remaining operations.
//!
//! # Custom Configuration
//!
//! Configure overrides with the builder's [`crypto`](crate::Authr::crypto)
//! method. Each operation with an inverse is an atomic closure pair: both
//! closures are required, each pair is independent, and omitted pairs keep
//! their defaults. Password closures are asynchronous; the other pairs are
//! synchronous. All closures must be `Send + Sync + 'static`.
//!
//! ```no_run
//! use authr_core::{
//!     Authr, AuthrConfig, config::BaseUrl,
//!     crypto::{AuthrCryptoConfig, AuthrCryptoError},
//! };
//!
//! # async fn build() -> Result<(), authr_core::AuthrError> {
//! # struct ApplicationPool;
//! # let pool = std::sync::Arc::new(ApplicationPool);
//! let router = Authr::new()
//!     .config(AuthrConfig {
//!         app_name: "Example Service".into(),
//!         base_url: BaseUrl::from("https://api.example.com"),
//!         base_path: "/api/auth".into(),
//!         secret: "replace-with-at-least-32-random-bytes".into(),
//!         trusted_origins: Default::default(),
//!     })
//!     .database(pool)
//!     .crypto(
//!         AuthrCryptoConfig::new()
//!             .password(
//!                 |password: String| async move {
//!                     Ok::<_, AuthrCryptoError>(format!("custom-password:{password}"))
//!                 },
//!                 |password: String, hash: String| async move {
//!                     Ok(hash == format!("custom-password:{password}"))
//!                 },
//!             )
//!             .session_token(
//!                 |token| Ok(format!("custom-session:{token}")),
//!                 |token, hash| Ok(hash == format!("custom-session:{token}")),
//!             )
//!             .verification_identifier(
//!                 |identifier| Ok(format!("custom-identifier:{identifier}")),
//!                 |identifier, hash| Ok(hash == format!("custom-identifier:{identifier}")),
//!             )
//!             .encryption(
//!                 |plaintext| Ok(format!("enc:v1:{plaintext}")),
//!                 |encrypted| {
//!                     encrypted
//!                         .strip_prefix("enc:v1:")
//!                         .map(str::to_owned)
//!                         .ok_or(AuthrCryptoError::InvalidCiphertext)
//!                 },
//!             ),
//!     )
//!     .build()
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! Changing a hasher, token hasher, or encryptor does not migrate stored
//! data. Custom verifiers and decryptors must remain compatible with
//! existing records, or those records must be migrated explicitly.
//!
//! This module does not implement authentication flows or manage the storage
//! of cryptographic values; those responsibilities belong to the components
//! that use these operations.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use hkdf::Hkdf;
use sha2::Sha256;

mod encryption;
mod error;
mod password;
mod token;

pub(crate) use encryption::{decrypt_value, encrypt_value, hmac_sha256_hex};
pub use error::AuthrCryptoError;
pub use password::{create_argon2, hash_password, verify_password};
pub use token::generate_random_token;

/// A boxed, sendable future returned by an asynchronous cryptographic
/// operation.
pub(crate) type CryptoFuture<T> =
    Pin<Box<dyn Future<Output = Result<T, AuthrCryptoError>> + Send + 'static>>;

pub(crate) type PasswordHasherFn = Arc<dyn Fn(String) -> CryptoFuture<String> + Send + Sync>;
pub(crate) type PasswordVerifierFn =
    Arc<dyn Fn(String, String) -> CryptoFuture<bool> + Send + Sync>;
pub(crate) type StringCryptoFn =
    Arc<dyn for<'a> Fn(&'a str) -> Result<String, AuthrCryptoError> + Send + Sync>;
pub(crate) type VerifyFn =
    Arc<dyn for<'a, 'b> Fn(&'a str, &'b str) -> Result<bool, AuthrCryptoError> + Send + Sync>;

/// Custom cryptographic operation pairs applied to an [`AuthrCrypto`].
///
/// Every pair is optional and independent. Configuring one pair does not
/// affect the others, and omitted pairs retain the built-in
/// implementations. Both halves of a pair are required arguments to their
/// configuration method, so a hasher can never be configured without its
/// matching verifier, or an encryptor without its matching decryptor.
///
/// Pass an `AuthrCryptoConfig` to [`Authr::crypto`](crate::Authr::crypto) to
/// apply it to the shared provider created during `build`.
#[derive(Clone, Default)]
pub struct AuthrCryptoConfig {
    password: Option<(PasswordHasherFn, PasswordVerifierFn)>,
    session_token: Option<(StringCryptoFn, VerifyFn)>,
    verification_identifier: Option<(StringCryptoFn, VerifyFn)>,
    encryption: Option<(StringCryptoFn, StringCryptoFn)>,
}

impl AuthrCryptoConfig {
    /// Creates an empty configuration that keeps all built-in defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures password hashing and verification.
    ///
    /// The hasher receives a plaintext password and returns the stored hash
    /// string. The verifier receives the submitted password followed by the
    /// stored hash and returns whether they match. Both closures may be
    /// asynchronous, must be `Send + Sync + 'static`, and their returned
    /// futures must be `Send + 'static`.
    ///
    /// When omitted, Authr uses the built-in Argon2id implementation.
    /// Existing Argon2id hashes remain verifiable under the default; a custom
    /// verifier must understand any stored hash format it will be asked to
    /// verify, and the custom hasher must produce a format accepted by the
    /// verifier.
    ///
    /// # Errors
    ///
    /// Errors returned by either function are propagated by the
    /// corresponding password operation.
    #[must_use]
    pub fn password<H, HFut, V, VFut>(mut self, hasher: H, verifier: V) -> Self
    where
        H: Fn(String) -> HFut + Send + Sync + 'static,
        HFut: Future<Output = Result<String, AuthrCryptoError>> + Send + 'static,
        V: Fn(String, String) -> VFut + Send + Sync + 'static,
        VFut: Future<Output = Result<bool, AuthrCryptoError>> + Send + 'static,
    {
        let hasher: PasswordHasherFn = Arc::new(move |password| Box::pin(hasher(password)));
        let verifier: PasswordVerifierFn =
            Arc::new(move |password, hash| Box::pin(verifier(password, hash)));
        self.password = Some((hasher, verifier));
        self
    }

    /// Configures session-token hashing and verification.
    ///
    /// The hasher receives a raw session token and returns the stored hash.
    /// The verifier receives the raw token followed by the stored hash and
    /// returns whether they match. Both closures are synchronous and must be
    /// `Send + Sync + 'static`. The hasher must be deterministic so session
    /// lookups can match stored hashes.
    ///
    /// When omitted, Authr uses HMAC-SHA256 with the derived session subkey.
    /// Changing the hash format or secret invalidates existing stored
    /// session-token hashes unless the verifier remains compatible with the
    /// old format (or records are migrated). A custom verifier must accept
    /// any stored hash format it will be asked to verify, and the custom
    /// hasher must be deterministic and match the verifier.
    ///
    /// # Errors
    ///
    /// Errors returned by either function are propagated by the
    /// corresponding operation.
    #[must_use]
    pub fn session_token<H, V>(mut self, hasher: H, verifier: V) -> Self
    where
        H: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
        V: Fn(&str, &str) -> Result<bool, AuthrCryptoError> + Send + Sync + 'static,
    {
        let hasher: StringCryptoFn = Arc::new(hasher);
        let verifier: VerifyFn = Arc::new(verifier);
        self.session_token = Some((hasher, verifier));
        self
    }

    /// Configures verification-identifier hashing and verification.
    ///
    /// The hasher receives a raw verification identifier (including any
    /// purpose prefix) and returns the stored hash. The verifier receives
    /// the raw identifier followed by the stored hash and returns whether
    /// they match. Both closures are synchronous and must be
    /// `Send + Sync + 'static`. The hasher must be deterministic so stored
    /// verifications can be found.
    ///
    /// When omitted, Authr uses HMAC-SHA256 with the derived signing
    /// subkey. Changing the hash format or secret invalidates existing
    /// stored verification identifiers unless the verifier remains
    /// compatible with the old format (or records are migrated). A custom
    /// verifier must accept any stored hash format it will be asked to
    /// verify, and the custom hasher must be deterministic and match the
    /// verifier.
    ///
    /// # Errors
    ///
    /// Errors returned by either function are propagated by the
    /// corresponding operation.
    #[must_use]
    pub fn verification_identifier<H, V>(mut self, hasher: H, verifier: V) -> Self
    where
        H: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
        V: Fn(&str, &str) -> Result<bool, AuthrCryptoError> + Send + Sync + 'static,
    {
        let hasher: StringCryptoFn = Arc::new(hasher);
        let verifier: VerifyFn = Arc::new(verifier);
        self.verification_identifier = Some((hasher, verifier));
        self
    }

    /// Configures encryption and decryption.
    ///
    /// The encryptor receives plaintext and returns ciphertext suitable for
    /// storage. The decryptor receives stored ciphertext and returns the
    /// original plaintext. Both closures are synchronous and must be
    /// `Send + Sync + 'static`.
    ///
    /// When omitted, Authr uses ChaCha20-Poly1305 with the derived
    /// encryption subkey and the `enc:v1:` format, so existing ciphertexts
    /// remain decryptable. Changing the encryption format or secret affects
    /// stored ciphertext: records are not migrated automatically. A custom
    /// decryptor must accept any stored format it will be asked to decrypt
    /// (including existing `enc:v1:` records when migrating), and a custom
    /// encryptor must produce ciphertext its paired decryptor accepts.
    ///
    /// # Errors
    ///
    /// Errors returned by either function are propagated by the
    /// corresponding operation.
    #[must_use]
    pub fn encryption<E, D>(mut self, encrypt: E, decrypt: D) -> Self
    where
        E: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
        D: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
    {
        let encrypt: StringCryptoFn = Arc::new(encrypt);
        let decrypt: StringCryptoFn = Arc::new(decrypt);
        self.encryption = Some((encrypt, decrypt));
        self
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

/// Provides the cryptographic operations used throughout Authr.
///
/// By default, password operations use Argon2id, while token hashing,
/// verification, and encryption use keys derived from the application secret
/// with HKDF-SHA256.
///
/// Each operation can be customized independently through a pair of
/// corresponding functions:
///
/// - [`with_password`](Self::with_password) configures password hashing
///   and verification.
/// - [`with_session_token`](Self::with_session_token) configures session
///   token hashing and verification.
/// - [`with_verification_identifier`](Self::with_verification_identifier)
///   configures verification-identifier hashing and verification.
/// - [`with_encryption`](Self::with_encryption) configures encryption
///   and decryption.
///
/// Both functions in a pair must be provided together to ensure that
/// values produced by one operation can be handled by its counterpart.
/// Configuring one pair does not affect the others. Multiple pairs can be
/// applied together with [`with_config`](Self::with_config) and an
/// [`AuthrCryptoConfig`].
///
/// Cloned instances share the configured operations and can be used
/// throughout Authr's request handling.
///
/// # Compatibility
///
/// Custom implementations are responsible for remaining compatible with
/// values already stored by the application. Changing an implementation
/// does not automatically migrate existing passwords, tokens, or encrypted
/// data. When changing formats, ensure that the corresponding verification
/// or decryption operation can still handle existing values.
#[derive(Clone)]
pub struct AuthrCrypto {
    pub(crate) password_hasher: PasswordHasherFn,
    pub(crate) password_verifier: PasswordVerifierFn,

    pub(crate) session_token_hasher: StringCryptoFn,
    pub(crate) session_token_verifier: VerifyFn,

    pub(crate) verification_identifier_hasher: StringCryptoFn,
    pub(crate) verification_identifier_verifier: VerifyFn,

    pub(crate) encryptor: StringCryptoFn,
    pub(crate) decryptor: StringCryptoFn,
}

impl fmt::Debug for AuthrCrypto {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthrCrypto")
            .field("keys", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl AuthrCrypto {
    // ----- Construction

    /// Creates a provider using the default cryptographic implementations
    /// derived from the supplied application secret.
    ///
    /// The secret is expanded with HKDF-SHA256 into independent 32-byte
    /// subkeys for session-token hashing, verification-identifier hashing,
    /// and ChaCha20-Poly1305 encryption. Password operations use Argon2id.
    pub fn from_secret(secret: &str) -> Self {
        let hkdf = Hkdf::<Sha256>::new(Some(b"authr"), secret.as_bytes());
        let argon2 = Arc::new(create_argon2());

        // ----- Password Hashing
        let hasher_argon2 = Arc::clone(&argon2);
        let password_hasher: PasswordHasherFn = Arc::new(move |password| {
            let argon2 = Arc::clone(&hasher_argon2);
            Box::pin(async move { hash_password(argon2, password).await })
        });

        let verifier_argon2 = Arc::clone(&argon2);
        let password_verifier: PasswordVerifierFn = Arc::new(move |password, hash| {
            let argon2 = Arc::clone(&verifier_argon2);
            Box::pin(async move { verify_password(argon2, password, hash).await })
        });

        // ----- Session Hashing
        let mut session_key = [0u8; 32];
        hkdf.expand(b"session", &mut session_key)
            .expect("32 bytes is a valid HKDF output length");
        let session_token_hasher: StringCryptoFn =
            Arc::new(move |token| Ok(hmac_sha256_hex(&session_key, token)));
        let session_token_verifier: VerifyFn = Arc::new(move |token, hash| {
            let expected = hmac_sha256_hex(&session_key, token);
            Ok(constant_time_eq(expected.as_bytes(), hash.as_bytes()))
        });

        // ----- Identifier Hashing
        let mut signing_key = [0u8; 32];
        hkdf.expand(b"signing", &mut signing_key)
            .expect("32 bytes is a valid HKDF output length");
        let verification_identifier_hasher: StringCryptoFn =
            Arc::new(move |identifier| Ok(hmac_sha256_hex(&signing_key, identifier)));
        let verification_identifier_verifier: VerifyFn = Arc::new(move |identifier, hash| {
            let expected = hmac_sha256_hex(&signing_key, identifier);
            Ok(constant_time_eq(expected.as_bytes(), hash.as_bytes()))
        });

        // ----- Encryption/Decryption
        let mut encryption_key = [0u8; 32];
        hkdf.expand(b"encryption", &mut encryption_key)
            .expect("32 bytes is a valid HKDF output length");
        let encryptor: StringCryptoFn =
            Arc::new(move |plaintext| encrypt_value(&encryption_key, plaintext));
        let decryptor: StringCryptoFn =
            Arc::new(move |encrypted| decrypt_value(&encryption_key, encrypted));

        Self {
            password_hasher,
            password_verifier,
            session_token_hasher,
            session_token_verifier,
            verification_identifier_hasher,
            verification_identifier_verifier,
            encryptor,
            decryptor,
        }
    }

    // ----- Pair Configuration

    /// Applies custom operation pairs from `config`.
    ///
    /// Pairs that are present in `config` replace both of their
    /// corresponding built-in operations atomically. Pairs that are absent
    /// keep their existing implementations.
    #[must_use]
    pub fn with_config(mut self, config: AuthrCryptoConfig) -> Self {
        if let Some((hasher, verifier)) = config.password {
            self.password_hasher = hasher;
            self.password_verifier = verifier;
        }
        if let Some((hasher, verifier)) = config.session_token {
            self.session_token_hasher = hasher;
            self.session_token_verifier = verifier;
        }
        if let Some((hasher, verifier)) = config.verification_identifier {
            self.verification_identifier_hasher = hasher;
            self.verification_identifier_verifier = verifier;
        }
        if let Some((encrypt, decrypt)) = config.encryption {
            self.encryptor = encrypt;
            self.decryptor = decrypt;
        }
        self
    }

    /// Configures password hashing and verification.
    ///
    /// This is a convenience wrapper around [`with_config`](Self::with_config)
    /// for configuring a single pair.
    #[must_use]
    pub fn with_password<H, HFut, V, VFut>(self, hasher: H, verifier: V) -> Self
    where
        H: Fn(String) -> HFut + Send + Sync + 'static,
        HFut: Future<Output = Result<String, AuthrCryptoError>> + Send + 'static,
        V: Fn(String, String) -> VFut + Send + Sync + 'static,
        VFut: Future<Output = Result<bool, AuthrCryptoError>> + Send + 'static,
    {
        self.with_config(AuthrCryptoConfig::new().password(hasher, verifier))
    }

    /// Configures session-token hashing and verification.
    ///
    /// This is a convenience wrapper around [`with_config`](Self::with_config)
    /// for configuring a single pair.
    #[must_use]
    pub fn with_session_token<H, V>(self, hasher: H, verifier: V) -> Self
    where
        H: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
        V: Fn(&str, &str) -> Result<bool, AuthrCryptoError> + Send + Sync + 'static,
    {
        self.with_config(AuthrCryptoConfig::new().session_token(hasher, verifier))
    }

    /// Configures verification-identifier hashing and verification.
    ///
    /// This is a convenience wrapper around [`with_config`](Self::with_config)
    /// for configuring a single pair.
    #[must_use]
    pub fn with_verification_identifier<H, V>(self, hasher: H, verifier: V) -> Self
    where
        H: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
        V: Fn(&str, &str) -> Result<bool, AuthrCryptoError> + Send + Sync + 'static,
    {
        self.with_config(AuthrCryptoConfig::new().verification_identifier(hasher, verifier))
    }

    /// Configures encryption and decryption.
    ///
    /// This is a convenience wrapper around [`with_config`](Self::with_config)
    /// for configuring a single pair.
    #[must_use]
    pub fn with_encryption<E, D>(self, encrypt: E, decrypt: D) -> Self
    where
        E: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
        D: Fn(&str) -> Result<String, AuthrCryptoError> + Send + Sync + 'static,
    {
        self.with_config(AuthrCryptoConfig::new().encryption(encrypt, decrypt))
    }

    // ----- Password Operations

    /// Hashes a password using the configured hasher.
    ///
    /// The default implementation uses Argon2id.
    ///
    /// # Errors
    ///
    /// Returns an error if hashing fails.
    pub async fn hash_password(&self, password: String) -> Result<String, AuthrCryptoError> {
        (self.password_hasher)(password).await
    }

    /// Verifies a password against a stored hash.
    ///
    /// Returns `Ok(true)` if the password matches, `Ok(false)` if it does
    /// not, or an error if verification cannot be completed.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored hash is invalid or verification fails.
    pub async fn verify_password(
        &self,
        password: String,
        hash: String,
    ) -> Result<bool, AuthrCryptoError> {
        (self.password_verifier)(password, hash).await
    }

    // ----- Session Token Operations

    /// Hashes a session token for storage.
    ///
    /// # Errors
    ///
    /// Returns an error if hashing fails.
    pub fn hash_session_token(&self, token: &str) -> Result<String, AuthrCryptoError> {
        (self.session_token_hasher)(token)
    }

    /// Verifies a session token against its stored representation.
    ///
    /// # Errors
    ///
    /// Returns an error if verification fails.
    pub fn verify_session_token(
        &self,
        token: &str,
        token_hash: &str,
    ) -> Result<bool, AuthrCryptoError> {
        (self.session_token_verifier)(token, token_hash)
    }

    // ----- Verification Identifier Operations

    /// Hashes a verification identifier for storage.
    ///
    /// # Errors
    ///
    /// Returns an error if hashing fails.
    pub fn hash_verification_identifier(
        &self,
        identifier: &str,
    ) -> Result<String, AuthrCryptoError> {
        (self.verification_identifier_hasher)(identifier)
    }

    /// Verifies a verification identifier against its stored representation.
    ///
    /// # Errors
    ///
    /// Returns an error if verification fails.
    pub fn verify_verification_identifier(
        &self,
        identifier: &str,
        identifier_hash: &str,
    ) -> Result<bool, AuthrCryptoError> {
        (self.verification_identifier_verifier)(identifier, identifier_hash)
    }

    // ----- Encryption Operations

    /// Encrypts a value using the configured encryptor.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption fails.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, AuthrCryptoError> {
        (self.encryptor)(plaintext)
    }

    /// Encrypts a value if present, preserving `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption fails.
    pub fn encrypt_optional(
        &self,
        plaintext: Option<&str>,
    ) -> Result<Option<String>, AuthrCryptoError> {
        plaintext.map(|value| self.encrypt(value)).transpose()
    }

    /// Decrypts a stored value using the configured decryptor.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails.
    pub fn decrypt(&self, encrypted: &str) -> Result<String, AuthrCryptoError> {
        (self.decryptor)(encrypted)
    }

    /// Decrypts a value if present, preserving `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails.
    pub fn decrypt_optional(
        &self,
        encrypted: Option<&str>,
    ) -> Result<Option<String>, AuthrCryptoError> {
        encrypted.map(|value| self.decrypt(value)).transpose()
    }
}
