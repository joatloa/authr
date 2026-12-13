use std::{
    fmt,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use uniroute::Extensions;

use crate::crypto::{AuthrCryptoError, AuthrSecrets};

pub mod schema;
pub use schema::{AuthrDatabaseSchema, EntitySchema, FieldSchema, FieldType, SchemaError};

/// Shared connection pool, cryptographic secrets, schema registry and plugin
/// extensions.
///
/// The pool wrapper provides shared access to the connection pool and
/// resources used by Authr and its plugins.
///
/// It owns the single [`AuthrDatabaseSchema`] shared by all plugins.
///
/// Cloning this type does not clone the underlying pool or shared resources.
/// All clones refer to the same pool, secrets, schema and extensions.
pub struct AuthrPool<P> {
    pool: Arc<P>,
    secrets: Arc<AuthrSecrets>,
    extensions: Arc<RwLock<Extensions>>,
    schema: Arc<RwLock<AuthrDatabaseSchema>>,
}

impl<P> Clone for AuthrPool<P> {
    fn clone(&self) -> Self {
        Self {
            pool: Arc::clone(&self.pool),
            secrets: Arc::clone(&self.secrets),
            extensions: Arc::clone(&self.extensions),
            schema: Arc::clone(&self.schema),
        }
    }
}

impl<P> fmt::Debug for AuthrPool<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthrPool")
            .field("secrets", &self.secrets)
            .finish_non_exhaustive()
    }
}

impl<P> AuthrPool<P> {
    // ----- Construction

    /// Wraps a shared connection pool.
    ///
    /// The supplied `Arc` is retained, allowing the application and Authr to
    /// share ownership of the same connection pool.
    ///
    /// The global secret is used to derive the cryptographic secrets shared
    /// by Authr and its plugins.
    pub fn new(pool: Arc<P>, secret: impl AsRef<str>) -> Self {
        Self {
            pool,
            secrets: Arc::new(AuthrSecrets::new(secret.as_ref())),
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

    // ----- Cryptographic secrets

    /// Returns the common secrets derived from the global secret.
    pub fn secrets(&self) -> &AuthrSecrets {
        self.secrets.as_ref()
    }

    /// Hashes a session token using the shared session secret.
    ///
    /// Store the resulting hash instead of the original session token.
    pub fn hash_session_token(&self, token: &str) -> String {
        self.secrets.hash_session_token(token)
    }

    /// Hashes a verification identifier using the shared signing secret.
    pub fn hash_verification_identifier(&self, identifier: &str) -> String {
        self.secrets.hash_verification_identifier(identifier)
    }

    /// Encrypts a value using ChaCha20-Poly1305.
    ///
    /// The returned value can be stored and later decrypted using
    /// [`decrypt`](Self::decrypt).
    pub fn encrypt(&self, plaintext: &str) -> Result<String, AuthrCryptoError> {
        self.secrets().encrypt(plaintext)
    }

    /// Decrypts a value previously encrypted with [`encrypt`](Self::encrypt).
    pub fn decrypt(&self, encrypted: &str) -> Result<String, AuthrCryptoError> {
        self.secrets().decrypt(encrypted)
    }

    // ----- Schema registry

    /// Returns read access to the schema registry shared by all plugins.
    ///
    /// The returned guard holds a read lock. Keep its lifetime short and
    /// never hold it across an `.await`.
    pub fn schema(&self) -> RwLockReadGuard<'_, AuthrDatabaseSchema> {
        self.schema.read().expect("Authr schema lock poisoned")
    }

    /// Returns write access to the schema registry shared by all plugins.
    ///
    /// The returned guard holds a write lock. Prefer
    /// [`update_schema`](Self::update_schema) when a failing change must not
    /// leave partial contributions behind.
    pub fn schema_mut(&self) -> RwLockWriteGuard<'_, AuthrDatabaseSchema> {
        self.schema.write().expect("Authr schema lock poisoned")
    }

    /// Applies a change to the shared schema atomically.
    ///
    /// The closure operates on a copy of the current schema. The copy replaces
    /// the shared registry only if the closure returns `Ok`. An error leaves
    /// the original schema unchanged.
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
    /// plugin-specific fields to the pool wrapper.
    ///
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
    /// registered.
    ///
    /// The requested type must implement `Clone`, since the extension
    /// collection retains ownership of its registered value.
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
