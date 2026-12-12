use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand::rngs::OsRng;

use crate::{AuthrDatabase, config::AuthrConfig};

pub struct GlobalContext<P>
where
    P: Send + Sync + 'static,
{
    pub argon: Argon2<'static>,
    pub config: AuthrConfig,
    pub database: AuthrDatabase<P>,
}

impl<P> GlobalContext<P>
where
    P: Send + Sync + 'static,
{
    pub async fn hash_password(&self, password: String) -> Result<String, String> {
        let argon = self.argon.clone();

        tokio::task::spawn_blocking(move || {
            let salt = SaltString::generate(&mut OsRng);
            argon
                .hash_password(password.as_bytes(), &salt)
                .map(|hash| hash.to_string())
                .map_err(|_| "Password hashing failed.".to_string())
        })
        .await
        .map_err(|_| "Password hashing failed".to_string())?
    }

    pub async fn verify_password(&self, password: String, hash: String) -> Result<bool, String> {
        let argon = self.argon.clone();

        tokio::task::spawn_blocking(move || {
            let parsed_hash =
                PasswordHash::new(&hash).map_err(|_| "Verify password failed.".to_string())?;
            Ok(argon
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok())
        })
        .await
        .map_err(|_| "Verify password failed.".to_string())?
    }
}
