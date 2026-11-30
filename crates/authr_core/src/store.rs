use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use thiserror::Error;

use authr_common::types::{Account, Session, User, Verification};

use crate::{
    crypto::{AuthrCryptoError, AuthrSecrets},
    database::{
        AccountDeleteFilter, AccountListFilter, AccountLookup, AuthDatabase, AuthDatabaseError,
        SessionDeleteFilter, SessionListFilter, SessionLookup, UserDeleteFilter, UserLookupFilter,
        VerificationDeleteFilter, VerificationLookup,
    },
};

// -------------------- Errors --------------------

#[derive(Debug, Error)]
pub enum AuthrStoreError {
    #[error(transparent)]
    Database(#[from] AuthDatabaseError),

    #[error(transparent)]
    Crypto(#[from] AuthrCryptoError),
}

pub type StoreResult<T> = Result<T, AuthrStoreError>;

const HASHED_IDENTIFIER_PREFIX: &str = "hmac:v1:";

// -------------------- Store --------------------

/// Convenience facade over [`AuthDatabase`] with operation-specific methods.
#[derive(Debug, Clone)]
pub struct AuthrStore<D: AuthDatabase> {
    database: Arc<D>,
    secrets: Arc<AuthrSecrets>,
    encrypt_oauth_tokens: bool,
}

impl<D: AuthDatabase> AuthrStore<D> {
    /// Wraps a persistence implementation.
    pub fn new(database: Arc<D>, secrets: Arc<AuthrSecrets>, encrypt_oauth_tokens: bool) -> Self {
        Self {
            database: database.into(),
            secrets,
            encrypt_oauth_tokens,
        }
    }

    // -------------------- Users --------------------

    /// Creates a user.
    pub async fn create_user(&self, user: User) -> StoreResult<User> {
        self.database.create_user(user).await.map_err(Into::into)
    }

    /// Creates a user and their credential account.
    pub async fn create_user_with_credential(
        &self,
        user: User,
        password_hash: String,
    ) -> StoreResult<User> {
        let account = Account::new_credential(user.id, password_hash);

        let (created_user, _) = self
            .database
            .create_user_with_account(user, account)
            .await?;

        Ok(created_user)
    }

    /// Creates a user and their social account.
    pub async fn create_user_with_social_account(
        &self,
        user: User,
        provider_id: String,
        account_id: String,
        access_token: Option<String>,
        refresh_token: Option<String>,
        access_token_expires_at: Option<DateTime<Utc>>,
        refresh_token_expires_at: Option<DateTime<Utc>>,
        scope: Option<String>,
        id_token: Option<String>,
    ) -> StoreResult<User> {
        let mut account = Account::new_social(
            user.id,
            provider_id,
            account_id,
            access_token,
            refresh_token,
            access_token_expires_at,
            refresh_token_expires_at,
            scope,
            id_token,
        );

        self.encrypt_account_tokens(&mut account)?;

        let (created_user, _) = self
            .database
            .create_user_with_account(user, account)
            .await?;

        Ok(created_user)
    }

    /// Finds a user by their ID.
    pub async fn find_user_by_id(&self, user_id: &str) -> StoreResult<Option<User>> {
        self.database
            .find_user(UserLookupFilter::Id(user_id))
            .await
            .map_err(Into::into)
    }

    /// Finds a user by their email address.
    pub async fn find_user_by_email(&self, email: &str) -> StoreResult<Option<User>> {
        self.database
            .find_user(UserLookupFilter::Email(email))
            .await
            .map_err(Into::into)
    }

    /// Updates a user.
    pub async fn update_user(&self, user: User) -> StoreResult<Option<User>> {
        self.database.update_user(user).await.map_err(Into::into)
    }

    /// Deletes a user by their ID.
    pub async fn delete_user_by_id(&self, user_id: &str) -> StoreResult<bool> {
        self.database
            .delete_user(UserDeleteFilter::Id(user_id))
            .await
            .map_err(Into::into)
    }

    /// Deletes a user by their email address.
    pub async fn delete_user_by_email(&self, email: &str) -> StoreResult<bool> {
        self.database
            .delete_user(UserDeleteFilter::Email(email))
            .await
            .map_err(Into::into)
    }

    // -------------------- Sessions --------------------

    /// Creates a session and hashes its token before persisting it.
    ///
    /// Returns the session with its original, unhashed token.
    /// Sessions last 30 days when `remember_me` is enabled, otherwise 1 day.
    pub async fn create_session(
        &self,
        mut session: Session,
        lifetime: Duration,
    ) -> StoreResult<Session> {
        let raw_token = session.token.clone();

        session.token = self.secrets.hash_session_token(&raw_token);

        let mut session = self.database.create_session(session, lifetime).await?;

        session.token = raw_token;

        Ok(session)
    }
    /// Finds a session by its raw token.
    pub async fn find_session_by_token(&self, raw_token: &str) -> StoreResult<Option<Session>> {
        let token_hash = self.secrets.hash_session_token(raw_token);

        self.database
            .find_session(SessionLookup::TokenHash(&token_hash))
            .await
            .map_err(Into::into)
    }

    /// Finds all sessions belonging to a user.
    pub async fn find_sessions_by_user_id(&self, user_id: &str) -> StoreResult<Vec<Session>> {
        self.database
            .find_sessions(SessionListFilter::UserId(user_id))
            .await
            .map_err(Into::into)
    }

    /// Finds all sessions belonging to a user except the specified session.
    pub async fn find_other_sessions(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> StoreResult<Vec<Session>> {
        self.database
            .find_sessions(SessionListFilter::UserIdExcept {
                user_id,
                session_id,
            })
            .await
            .map_err(Into::into)
    }

    /// Updates a session.
    pub async fn update_session(&self, session: Session) -> StoreResult<Option<Session>> {
        self.database
            .update_session(session)
            .await
            .map_err(Into::into)
    }

    /// Deletes a session by its raw token.
    pub async fn delete_session_by_token(&self, raw_token: &str) -> StoreResult<bool> {
        let token_hash = self.secrets.hash_session_token(raw_token);

        self.database
            .delete_session(SessionDeleteFilter::TokenHash(&token_hash))
            .await
            .map_err(Into::into)
    }

    /// Deletes all sessions belonging to a user.
    pub async fn delete_user_sessions(&self, user_id: &str) -> StoreResult<bool> {
        self.database
            .delete_session(SessionDeleteFilter::UserId(user_id))
            .await
            .map_err(Into::into)
    }

    /// Deletes all sessions belonging to a user except the specified session.
    pub async fn delete_other_sessions(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> StoreResult<bool> {
        self.database
            .delete_session(SessionDeleteFilter::UserIdExcept {
                user_id,
                session_id,
            })
            .await
            .map_err(Into::into)
    }

    /// Retrieves and deletes a session using its raw token.
    ///
    /// Returns the session if it existed, or `None` if no matching session
    /// was found.
    pub async fn consume_session_by_token(&self, token: &str) -> StoreResult<Option<Session>> {
        let session = self.find_session_by_token(token).await?;

        if session.is_some() {
            self.delete_session_by_token(token).await?;
        }

        Ok(session)
    }

    // -------------------- Account Encryption --------------------

    fn encrypt_account_tokens(&self, account: &mut Account) -> Result<(), AuthrStoreError> {
        if !self.encrypt_oauth_tokens {
            return Ok(());
        }

        if let Some(token) = account.access_token.as_mut() {
            *token = self.secrets.encrypt(token)?;
        }

        if let Some(token) = account.refresh_token.as_mut() {
            *token = self.secrets.encrypt(token)?;
        }

        if let Some(token) = account.id_token.as_mut() {
            *token = self.secrets.encrypt(token)?;
        }

        Ok(())
    }

    fn decrypt_account_tokens(&self, account: &mut Account) -> Result<(), AuthrStoreError> {
        if !self.encrypt_oauth_tokens {
            return Ok(());
        }

        if let Some(token) = account.access_token.as_mut() {
            *token = self.secrets.decrypt(token)?;
        }

        if let Some(token) = account.refresh_token.as_mut() {
            *token = self.secrets.decrypt(token)?;
        }

        if let Some(token) = account.id_token.as_mut() {
            *token = self.secrets.decrypt(token)?;
        }

        Ok(())
    }

    // -------------------- Accounts --------------------

    /// Creates an account, encrypting OAuth tokens before persistence.
    pub async fn create_account(&self, mut account: Account) -> StoreResult<Account> {
        self.encrypt_account_tokens(&mut account)?;

        let mut account = self.database.create_account(account).await?;

        self.decrypt_account_tokens(&mut account)?;

        Ok(account)
    }

    /// Finds an account by its ID.
    pub async fn find_account_by_id(&self, account_id: &str) -> StoreResult<Option<Account>> {
        let account = self
            .database
            .find_account(AccountLookup::Id(account_id))
            .await?;

        account
            .map(|mut account| {
                self.decrypt_account_tokens(&mut account)?;
                Ok(account)
            })
            .transpose()
    }

    /// Finds an account by its provider and provider-specific account ID.
    pub async fn find_account_by_provider(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> StoreResult<Option<Account>> {
        let account = self
            .database
            .find_account(AccountLookup::Provider {
                provider_id,
                account_id,
            })
            .await?;

        account
            .map(|mut account| {
                self.decrypt_account_tokens(&mut account)?;
                Ok(account)
            })
            .transpose()
    }

    /// Finds all accounts belonging to a user.
    pub async fn find_accounts_by_user_id(&self, user_id: &str) -> StoreResult<Vec<Account>> {
        let mut accounts = self
            .database
            .find_accounts(AccountListFilter::UserId(user_id))
            .await?;

        for account in &mut accounts {
            self.decrypt_account_tokens(account)?;
        }

        Ok(accounts)
    }

    /// Updates an account, encrypting OAuth tokens before persistence.
    pub async fn update_account(&self, mut account: Account) -> StoreResult<Option<Account>> {
        self.encrypt_account_tokens(&mut account)?;

        let account = self.database.update_account(account).await?;

        account
            .map(|mut account| {
                self.decrypt_account_tokens(&mut account)?;
                Ok(account)
            })
            .transpose()
    }

    /// Deletes an account by its ID.
    pub async fn delete_account_by_id(&self, account_id: &str) -> StoreResult<bool> {
        self.database
            .delete_account(AccountDeleteFilter::Id(account_id))
            .await
            .map_err(Into::into)
    }

    /// Deletes all accounts belonging to a user.
    pub async fn delete_accounts_by_user_id(&self, user_id: &str) -> StoreResult<bool> {
        self.database
            .delete_account(AccountDeleteFilter::UserId(user_id))
            .await
            .map_err(Into::into)
    }

    // -------------------- Verification Protection --------------------

    fn hash_verification_identifier(&self, identifier: &str) -> String {
        if identifier.starts_with(HASHED_IDENTIFIER_PREFIX) {
            return identifier.to_owned();
        }

        format!(
            "{HASHED_IDENTIFIER_PREFIX}{}",
            self.secrets.hash_verification_identifier(identifier)
        )
    }

    fn encrypt_verification(&self, verification: &mut Verification) -> Result<(), AuthrStoreError> {
        verification.identifier = self.hash_verification_identifier(&verification.identifier);

        verification.value = self.secrets.encrypt(&verification.value)?;

        Ok(())
    }

    fn decrypt_verification(&self, verification: &mut Verification) -> Result<(), AuthrStoreError> {
        verification.value = self.secrets.decrypt(&verification.value)?;

        Ok(())
    }

    // -------------------- Verifications --------------------

    /// Creates a verification with a hashed identifier and encrypted value.
    pub async fn create_verification(
        &self,
        mut verification: Verification,
    ) -> StoreResult<Verification> {
        self.encrypt_verification(&mut verification)?;

        let mut verification = self.database.create_verification(verification).await?;

        self.decrypt_verification(&mut verification)?;

        Ok(verification)
    }

    /// Finds a verification by its ID.
    pub async fn find_verification_by_id(
        &self,
        verification_id: &str,
    ) -> StoreResult<Option<Verification>> {
        let verification = self
            .database
            .find_verification(VerificationLookup::Id(verification_id))
            .await?;

        verification
            .map(|mut verification| {
                self.decrypt_verification(&mut verification)?;
                Ok(verification)
            })
            .transpose()
    }

    /// Finds a verification by its raw identifier.
    pub async fn find_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> StoreResult<Option<Verification>> {
        let identifier = self.hash_verification_identifier(identifier);

        let verification = self
            .database
            .find_verification(VerificationLookup::Identifier(&identifier))
            .await?;

        verification
            .map(|mut verification| {
                self.decrypt_verification(&mut verification)?;
                Ok(verification)
            })
            .transpose()
    }

    /// Updates a verification, preserving its already-hashed identifier.
    pub async fn update_verification(
        &self,
        mut verification: Verification,
    ) -> StoreResult<Option<Verification>> {
        self.encrypt_verification(&mut verification)?;

        let verification = self.database.update_verification(verification).await?;

        verification
            .map(|mut verification| {
                self.decrypt_verification(&mut verification)?;
                Ok(verification)
            })
            .transpose()
    }

    /// Deletes a verification by its ID.
    pub async fn delete_verification_by_id(&self, verification_id: &str) -> StoreResult<bool> {
        self.database
            .delete_verification(VerificationDeleteFilter::Id(verification_id))
            .await
            .map_err(Into::into)
    }

    /// Deletes all verifications matching a raw identifier.
    pub async fn delete_verifications_by_identifier(&self, identifier: &str) -> StoreResult<bool> {
        let identifier = self.hash_verification_identifier(identifier);

        self.database
            .delete_verification(VerificationDeleteFilter::Identifier(&identifier))
            .await
            .map_err(Into::into)
    }

    /// Atomically retrieves and deletes a verification using its raw identifier.
    pub async fn consume_verification(
        &self,
        identifier: &str,
    ) -> StoreResult<Option<Verification>> {
        let identifier = self.hash_verification_identifier(identifier);

        let verification = self.database.consume_verification(&identifier).await?;

        verification
            .map(|mut verification| {
                self.decrypt_verification(&mut verification)?;
                Ok(verification)
            })
            .transpose()
    }
}
