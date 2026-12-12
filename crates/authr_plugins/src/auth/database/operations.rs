use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

use crate::{
    auth::types::{Account, Session, User, Verification},
    common::DatabaseOperationsError,
};

#[async_trait]
pub trait AuthDatabaseOperations {
    // ---------- Users

    /// Creates a user.
    async fn create_user(&self, user: User) -> Result<User, DatabaseOperationsError>;
    /// Creates a user and their credential account.
    async fn create_user_with_credential(
        &self,
        user: User,
        password_hash: String,
    ) -> Result<User, DatabaseOperationsError>;
    /// Creates a user and their social account.
    async fn create_user_with_social_account(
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
    ) -> Result<User, DatabaseOperationsError>;
    /// Creats an user with an account atomically
    async fn create_user_with_account(
        &self,
        user: User,
        account: Account,
    ) -> Result<User, DatabaseOperationsError>;

    /// Finds a user by their ID.
    async fn find_user_by_id(&self, user_id: &str)
    -> Result<Option<User>, DatabaseOperationsError>;
    /// Finds a user by their email address.
    async fn find_user_by_email(
        &self,
        email: &str,
    ) -> Result<Option<User>, DatabaseOperationsError>;

    /// Updates a user.
    async fn update_user(&self, user: User) -> Result<Option<User>, DatabaseOperationsError>;

    /// Deletes a user by their ID.
    async fn delete_user_by_id(&self, user_id: &str) -> Result<bool, DatabaseOperationsError>;
    /// Deletes a user by their email address.
    async fn delete_user_by_email(&self, email: &str) -> Result<bool, DatabaseOperationsError>;

    // ---------- Sessions

    /// Creates a session and hashes its token before persisting it.
    ///
    /// Returns the session with its original, unhashed token.
    /// Sessions last 30 days when `remember_me` is enabled, otherwise 1 day.
    async fn create_session(
        &self,
        session: Session,
        lifetime: Duration,
    ) -> Result<Session, DatabaseOperationsError>;

    /// Finds a session by its raw token.
    async fn find_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<Session>, DatabaseOperationsError>;
    /// Finds all sessions belonging to a user.
    async fn find_sessions_by_user_id(
        &self,
        user_id: &str,
    ) -> Result<Vec<Session>, DatabaseOperationsError>;
    /// Finds all sessions belonging to a user except the specified session.
    async fn find_other_sessions(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<Vec<Session>, DatabaseOperationsError>;

    /// Updates a session.
    async fn update_session(
        &self,
        session: Session,
    ) -> Result<Option<Session>, DatabaseOperationsError>;

    /// Deletes a session by its raw token.
    async fn delete_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<bool, DatabaseOperationsError>;
    /// Deletes all sessions belonging to a user.
    async fn delete_user_sessions(&self, user_id: &str) -> Result<bool, DatabaseOperationsError>;
    /// Deletes all sessions belonging to a user except the specified session.
    async fn delete_other_sessions(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<bool, DatabaseOperationsError>;

    /// Retrieves and deletes a session using its raw token.
    ///
    /// Returns the session if it existed, or `None` if no matching session
    /// was found.
    async fn consume_session_by_token(
        &self,
        token: &str,
    ) -> Result<Option<Session>, DatabaseOperationsError>;

    // ---------- Accounts

    /// Creates an account.
    async fn create_account(&self, account: Account) -> Result<Account, DatabaseOperationsError>;

    /// Finds an account by its ID.
    async fn find_account_by_id(
        &self,
        account_id: &str,
    ) -> Result<Option<Account>, DatabaseOperationsError>;
    /// Finds an account by its provider and provider-specific account ID.
    async fn find_account_by_provider(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<Option<Account>, DatabaseOperationsError>;
    /// Finds all accounts belonging to a user.
    async fn find_accounts_by_user_id(
        &self,
        user_id: &str,
    ) -> Result<Vec<Account>, DatabaseOperationsError>;

    /// Updates an account.
    async fn update_account(
        &self,
        account: Account,
    ) -> Result<Option<Account>, DatabaseOperationsError>;

    /// Deletes an account by its ID.
    async fn delete_account_by_id(&self, account_id: &str)
    -> Result<bool, DatabaseOperationsError>;
    /// Deletes all accounts belonging to a user.
    async fn delete_accounts_by_user_id(
        &self,
        user_id: &str,
    ) -> Result<bool, DatabaseOperationsError>;

    // ---------- Verifications

    /// Creates a verification with a hashed identifier.
    async fn create_verification(
        &self,
        verification: Verification,
    ) -> Result<Verification, DatabaseOperationsError>;

    /// Finds a verification by its ID.
    async fn find_verification_by_id(
        &self,
        verification_id: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError>;
    /// Finds a verification by its raw identifier.
    async fn find_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError>;

    /// Updates a verification, preserving its already-hashed identifier.
    async fn update_verification(
        &self,
        verification: Verification,
    ) -> Result<Option<Verification>, DatabaseOperationsError>;

    /// Deletes a verification by its ID.
    async fn delete_verification_by_id(
        &self,
        verification_id: &str,
    ) -> Result<bool, DatabaseOperationsError>;
    /// Deletes all verifications matching a raw identifier.
    async fn delete_verifications_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<bool, DatabaseOperationsError>;

    /// Atomically retrieves and deletes a verification using its raw identifier.
    async fn consume_verification(
        &self,
        identifier: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError>;
}
