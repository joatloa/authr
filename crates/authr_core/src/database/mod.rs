//! Database persistence contract for Authr.
//!
//! This module defines the [`AuthDatabase`] trait, which abstracts the
//! persistence operations required by Authr's authentication flows.
//!
//! It also exposes the query filters and errors shared by database
//! implementations.
//!

mod error;
mod filters;

pub use error::AuthDatabaseError;
pub use filters::{
    AccountDeleteFilter, AccountListFilter, AccountLookup, SessionDeleteFilter, SessionListFilter,
    SessionLookup, UserDeleteFilter, UserLookupFilter, VerificationDeleteFilter,
    VerificationLookup,
};

// -------------------- Auth Database --------------------
use async_trait::async_trait;
use chrono::Duration;

use authr_common::types::{Account, Session, User, Verification};

pub type AuthDatabaseResult<T> = Result<T, AuthDatabaseError>;

/// Persistence contract required by Authr's authentication flows.
///
/// Implementations are responsible for persisting Authr's authentication models.
#[async_trait]
pub trait AuthDatabase: Send + Sync {
    // ----- Users

    /// Inserts a user and returns the persisted value.
    async fn create_user(&self, user: User) -> AuthDatabaseResult<User>;
    /// Inserts a user with an account atomically
    async fn create_user_with_account(
        &self,
        user: User,
        account: Account,
    ) -> AuthDatabaseResult<(User, Account)>;
    /// Finds one user matching the filter.
    async fn find_user(&self, query: UserLookupFilter<'_>) -> AuthDatabaseResult<Option<User>>;
    /// Updates a user by ID, returning `None` when it does not exist.
    async fn update_user(&self, user: User) -> AuthDatabaseResult<Option<User>>;
    /// Deletes matching users and reports whether any were removed.
    async fn delete_user(&self, query: UserDeleteFilter<'_>) -> AuthDatabaseResult<bool>;

    // ----- Sessions

    /// Creates a session using the supplied lifetime from the current time.
    async fn create_session(
        &self,
        session: Session,
        lifetime: Duration,
    ) -> AuthDatabaseResult<Session>;
    /// Finds one session matching the filter.
    async fn find_session(&self, query: SessionLookup<'_>) -> AuthDatabaseResult<Option<Session>>;
    /// Finds all sessions matching the filter.
    async fn find_sessions(&self, query: SessionListFilter<'_>)
    -> AuthDatabaseResult<Vec<Session>>;
    /// Updates a session by ID, returning `None` when it does not exist.
    async fn update_session(&self, session: Session) -> AuthDatabaseResult<Option<Session>>;
    /// Deletes matching sessions and reports whether any were removed.
    async fn delete_session(&self, query: SessionDeleteFilter<'_>) -> AuthDatabaseResult<bool>;

    // ----- Accounts

    /// Inserts an account and returns the persisted value.
    async fn create_account(&self, account: Account) -> AuthDatabaseResult<Account>;
    /// Finds one account matching the filter.
    async fn find_account(&self, query: AccountLookup<'_>) -> AuthDatabaseResult<Option<Account>>;
    /// Finds all accounts matching the filter.
    async fn find_accounts(&self, query: AccountListFilter<'_>)
    -> AuthDatabaseResult<Vec<Account>>;
    /// Updates an account by ID, returning `None` when it does not exist.
    async fn update_account(&self, account: Account) -> AuthDatabaseResult<Option<Account>>;
    /// Deletes matching accounts and reports whether any were removed.
    async fn delete_account(&self, query: AccountDeleteFilter<'_>) -> AuthDatabaseResult<bool>;

    // ----- Verifications

    /// Inserts a verification and returns the persisted value.
    async fn create_verification(
        &self,
        verification: Verification,
    ) -> AuthDatabaseResult<Verification>;
    /// Finds one verification by its unique ID.
    async fn find_verification(
        &self,
        query: VerificationLookup<'_>,
    ) -> AuthDatabaseResult<Option<Verification>>;
    /// Updates a verification by ID, returning `None` when it does not exist.
    async fn update_verification(
        &self,
        verification: Verification,
    ) -> AuthDatabaseResult<Option<Verification>>;
    /// Deletes matching verifications and reports whether any were removed.
    async fn delete_verification(
        &self,
        query: VerificationDeleteFilter<'_>,
    ) -> AuthDatabaseResult<bool>;
    /// Atomically returns and deletes the verification for an identifier.
    ///
    /// This operation must be atomic to prevent multiple concurrent requests
    /// from consuming the same verification.
    async fn consume_verification(
        &self,
        identifier: &str,
    ) -> AuthDatabaseResult<Option<Verification>>;
}
