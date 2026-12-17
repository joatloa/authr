//! Shared state and schema types passed between Authr and its plugins.
//!
//! [`AuthrStore`] wraps a connection pool together with the shared
//! [`AuthrCrypto`] provider, a lock-protected
//! [`AuthrDatabaseSchema`], and a generic extension map. Cloning an
//! `AuthrStore` shares the pool, schema, extensions, and configured
//! cryptographic closures, so plugins and middleware see the same state.
//!
//! The nested [`schema`] module defines the logical entity and field model
//! that plugins contribute during [`Plugin::register_schema`](crate::Plugin::register_schema).
//! The schema is descriptive metadata only; plugins still own migrations.

use std::{
    fmt,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use uniroute::Extensions;

use crate::crypto::{AuthrCrypto, AuthrCryptoError};

pub mod schema;
pub use schema::{AuthrDatabaseSchema, EntitySchema, FieldSchema, FieldType, SchemaError};

/// Shared store containing the connection pool, cryptographic provider, schema registry and plugin
/// extensions.
///
/// The store provides shared access to the connection pool and
/// resources used by Authr and its plugins.
///
/// Clones share the same pool, cryptographic closures, schema, and
/// extensions. The schema and extensions are protected by `RwLock`, so clones
/// can read and update them from different tasks. `Debug` output includes only
/// the redacted cryptography and deliberately omits the pool, schema, and
/// extensions.
pub struct AuthrStore<P> {
    pool: Arc<P>,
    crypto: AuthrCrypto,
    extensions: Arc<RwLock<Extensions>>,
    schema: Arc<RwLock<AuthrDatabaseSchema>>,
}

impl<P> Clone for AuthrStore<P> {
    /// Clones the shared handles without cloning the underlying pool or state.
    fn clone(&self) -> Self {
        Self {
            pool: Arc::clone(&self.pool),
            crypto: self.crypto.clone(),
            extensions: Arc::clone(&self.extensions),
            schema: Arc::clone(&self.schema),
        }
    }
}

impl<P> fmt::Debug for AuthrStore<P> {
    /// Formats a summary without exposing the pool, schema, or extensions.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthrStore")
            .field("crypto", &self.crypto)
            .finish_non_exhaustive()
    }
}

impl<P> AuthrStore<P> {
    // ----- Construction

    /// Wraps a shared connection pool and creates a default cryptographic
    /// provider derived from `secret`.
    ///
    /// The supplied `Arc` is retained, allowing the application and Authr to
    /// share ownership of the same connection pool. This constructor does not
    /// validate the secret length; [`Authr::build`](crate::Authr::build)
    /// enforces the 32-byte minimum before calling it. The schema starts empty
    /// and the extension map is empty.
    pub fn new(pool: Arc<P>, secret: impl AsRef<str>) -> Self {
        Self::with_crypto(pool, AuthrCrypto::from_secret(secret.as_ref()))
    }

    /// Wraps a shared connection pool with a preconfigured cryptographic
    /// provider.
    ///
    /// [`Authr::build`](crate::Authr::build) uses this constructor after
    /// applying any cryptographic pairs configured on the builder. The schema
    /// starts empty and the extension map is empty.
    pub fn with_crypto(pool: Arc<P>, crypto: AuthrCrypto) -> Self {
        Self {
            pool,
            crypto,
            extensions: Arc::default(),
            schema: Arc::default(),
        }
    }

    /// Wraps an owned connection pool and shares it through an `Arc`.
    ///
    /// Use [`new`](Self::new) when the application already manages the pool
    /// through shared ownership.
    pub fn from_pool(pool: P, secret: impl AsRef<str>) -> Self {
        Self::new(Arc::new(pool), secret)
    }

    // ----- Pool access

    /// Returns a borrowed reference to the underlying connection pool.
    pub fn pool(&self) -> &P {
        self.pool.as_ref()
    }

    /// Returns the connection pool through shared ownership.
    ///
    /// This is useful when passing the pool to another component that needs
    /// to retain its own `Arc`.
    pub fn shared_pool(&self) -> Arc<P> {
        Arc::clone(&self.pool)
    }

    // ----- Cryptography

    /// Returns the shared cryptographic provider.
    #[must_use]
    pub fn crypto(&self) -> &AuthrCrypto {
        &self.crypto
    }

    /// Hashes a password using the configured password hasher.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured password hasher; the
    /// default implementation returns [`AuthrCryptoError::PasswordHashing`].
    pub async fn hash_password(&self, password: String) -> Result<String, AuthrCryptoError> {
        self.crypto.hash_password(password).await
    }

    /// Verifies a password against a stored hash using the configured
    /// password verifier.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured password verifier; the
    /// default implementation returns [`AuthrCryptoError::InvalidPasswordHash`]
    /// or [`AuthrCryptoError::PasswordVerification`].
    pub async fn verify_password(
        &self,
        password: String,
        hash: String,
    ) -> Result<bool, AuthrCryptoError> {
        self.crypto.verify_password(password, hash).await
    }

    /// Hashes a session token using the configured session-token hasher.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured session-token hasher.
    pub fn hash_session_token(&self, token: &str) -> Result<String, AuthrCryptoError> {
        self.crypto.hash_session_token(token)
    }

    /// Verifies a session token against a stored hash using the configured
    /// session-token verifier.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured session-token verifier.
    pub fn verify_session_token(
        &self,
        token: &str,
        token_hash: &str,
    ) -> Result<bool, AuthrCryptoError> {
        self.crypto.verify_session_token(token, token_hash)
    }

    /// Hashes a verification identifier using the configured
    /// verification-identifier hasher.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured verification-identifier
    /// hasher.
    pub fn hash_verification_identifier(
        &self,
        identifier: &str,
    ) -> Result<String, AuthrCryptoError> {
        self.crypto.hash_verification_identifier(identifier)
    }

    /// Verifies a verification identifier against a stored hash using the
    /// configured verification-identifier verifier.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured verification-identifier
    /// verifier.
    pub fn verify_verification_identifier(
        &self,
        identifier: &str,
        identifier_hash: &str,
    ) -> Result<bool, AuthrCryptoError> {
        self.crypto
            .verify_verification_identifier(identifier, identifier_hash)
    }

    /// Encrypts a value using the configured encryption implementation.
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured encryptor.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, AuthrCryptoError> {
        self.crypto.encrypt(plaintext)
    }

    /// Decrypts a value previously encrypted with [`encrypt`](Self::encrypt).
    ///
    /// # Errors
    ///
    /// Returns any error produced by the configured decryptor.
    pub fn decrypt(&self, encrypted: &str) -> Result<String, AuthrCryptoError> {
        self.crypto.decrypt(encrypted)
    }

    // ----- Schema registry

    /// Returns read access to the schema registry shared by all plugins.
    ///
    /// The returned guard holds a read lock. Keep its lifetime short and
    /// never hold it across an `.await`. Panics if the lock is poisoned.
    pub fn schema(&self) -> RwLockReadGuard<'_, AuthrDatabaseSchema> {
        self.schema.read().expect("Authr schema lock poisoned")
    }

    /// Returns write access to the schema registry shared by all plugins.
    ///
    /// The returned guard holds a write lock. Prefer
    /// [`update_schema`](Self::update_schema) when a failing change must not
    /// leave partial contributions behind. Panics if the lock is poisoned.
    pub fn schema_mut(&self) -> RwLockWriteGuard<'_, AuthrDatabaseSchema> {
        self.schema.write().expect("Authr schema lock poisoned")
    }

    /// Applies a change to the shared schema atomically.
    ///
    /// The closure operates on a copy of the current schema. The copy replaces
    /// the shared registry only if the closure returns `Ok`. An error leaves
    /// the original schema unchanged. The write lock is held for the duration
    /// of the closure, so do not hold other locks or await inside it.
    pub fn update_schema<R, E>(
        &self,
        change: impl FnOnce(&mut AuthrDatabaseSchema) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut guard = self.schema_mut();
        let mut draft = guard.clone();
        let result = change(&mut draft)?;
        *guard = draft;
        Ok(result)
    }

    // ----- Extensions

    /// Registers plugin-owned data in the shared extension collection.
    ///
    /// Extensions allow plugins to share resources without adding
    /// plugin-specific fields to the pool wrapper. Each type has one slot;
    /// inserting a value of the same concrete type replaces the previous value.
    /// Use the schema registry for database schema metadata instead.
    pub fn insert_extension<E>(&self, extension: E)
    where
        E: Send + Sync + 'static,
    {
        self.extensions
            .write()
            .expect("Authr extensions lock poisoned")
            .insert(extension);
    }

    /// Retrieves a clone of a previously registered extension.
    ///
    /// Returns `None` when no extension of the requested type has been
    /// registered. The requested type must implement `Clone`, since the
    /// extension collection retains ownership of its registered value.
    pub fn extension<E>(&self) -> Option<E>
    where
        E: Clone + Send + Sync + 'static,
    {
        self.extensions
            .read()
            .expect("Authr extensions lock poisoned")
            .get::<E>()
            .cloned()
    }
}
