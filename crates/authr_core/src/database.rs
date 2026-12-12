use std::{
    fmt,
    sync::{Arc, RwLock},
};

use uniroute::Extensions;

use crate::crypto::{AuthrCryptoError, AuthrSecrets};

// -------------------- Database --------------------

/// Shared database pool, cryptographic secrets, and plugin extensions.
///
/// The database wrapper owns a shared connection pool. Plugins can use the
/// pool to acquire connections and register their own resources without
/// adding plugin-specific fields to the global configuration.
pub struct AuthrDatabase<P>
where
    P: Send + Sync + 'static,
{
    pool: Arc<P>,
    secrets: Arc<AuthrSecrets>,
    extensions: Arc<RwLock<Extensions>>,
}

impl<P> Clone for AuthrDatabase<P>
where
    P: Send + Sync + 'static,
{
    fn clone(&self) -> Self {
        Self {
            pool: Arc::clone(&self.pool),
            secrets: Arc::clone(&self.secrets),
            extensions: Arc::clone(&self.extensions),
        }
    }
}

impl<P> fmt::Debug for AuthrDatabase<P>
where
    P: Send + Sync + 'static,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthrDatabase")
            .field("pool", &"<SHARED>")
            .field("secrets", &self.secrets)
            .finish()
    }
}

impl<P> AuthrDatabase<P>
where
    P: Send + Sync + 'static,
{
    // ----- Construction

    /// Wraps a shared connection pool.
    pub fn new(pool: Arc<P>, secret: impl AsRef<str>) -> Self {
        Self {
            pool,
            secrets: Arc::new(AuthrSecrets::new(secret.as_ref())),
            extensions: Arc::new(RwLock::new(Extensions::default())),
        }
    }

    /// Wraps an owned connection pool and shares it through an `Arc`.
    pub fn from_pool(pool: P, secret: impl AsRef<str>) -> Self {
        Self::new(Arc::new(pool), secret)
    }

    // ----- Pool access

    /// Returns the underlying connection pool.
    pub fn pool(&self) -> &P {
        self.pool.as_ref()
    }

    /// Returns the connection pool through shared ownership.
    pub fn shared_pool(&self) -> Arc<P> {
        Arc::clone(&self.pool)
    }

    // ----- Cryptographic secrets

    /// Returns the common secrets derived from the global secret.
    pub fn secrets(&self) -> &AuthrSecrets {
        self.secrets.as_ref()
    }

    /// Hashes a session token using the shared session secret.
    pub fn hash_session_token(&self, token: &str) -> String {
        self.secrets.hash_session_token(token)
    }

    /// Hashes a verification identifier using the shared signing secret.
    pub fn hash_verification_identifier(&self, identifier: &str) -> String {
        self.secrets.hash_verification_identifier(identifier)
    }

    /// Encrypts a value using ChaCha20-Poly1305.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, AuthrCryptoError> {
        self.secrets().encrypt(plaintext)
    }

    /// Decrypts a value previously encrypted with `encrypt`.
    pub fn decrypt(&self, encrypted: &str) -> Result<String, AuthrCryptoError> {
        self.secrets().decrypt(encrypted)
    }

    // ----- Extensions

    /// Registers plugin-owned data in the shared extension collection.
    ///
    /// Plugins can use this to register schema metadata or other resources
    /// without adding plugin-specific fields to the global configuration.
    pub fn insert_extension<E>(&self, extension: E)
    where
        E: Send + Sync + 'static,
    {
        self.extensions
            .write()
            .expect("Authr database extensions lock poisoned")
            .insert(extension);
    }

    /// Retrieves a clone of a previously registered extension.
    pub fn extension<E>(&self) -> Option<E>
    where
        E: Clone + Send + Sync + 'static,
    {
        self.extensions
            .read()
            .expect("Authr database extensions lock poisoned")
            .get::<E>()
            .cloned()
    }
}
