use thiserror::Error;

use crate::{database::AuthDatabaseError, store::AuthrStoreError};

/// Errors returned by the framework-independent authentication core.
#[derive(Debug, Error)]
pub enum AuthrCoreError {
    // -------------------- Configuration --------------------
    #[error("Invalid authentication configuration: {0}")]
    InvalidConfiguration(&'static str),

    #[error("{0} is disabled")]
    FeatureDisabled(&'static str),

    // -------------------- Authentication --------------------
    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Email address has not been verified")]
    EmailNotVerified,

    #[error("Callback URL is invalid")]
    InvalidCallbackUrl,

    // -------------------- Users --------------------
    #[error("User not found")]
    UserNotFound,

    #[error("A user with this email already exists")]
    UserAlreadyExists,

    #[error("Invalid email address")]
    InvalidEmail,

    #[error("Invalid user name")]
    InvalidName,

    #[error("No fields to update")]
    NoFieldsToUpdate,

    // -------------------- Accounts --------------------
    #[error("Account linking is disabled")]
    AccountLinkingDisabled,

    #[error("Account was not found")]
    AccountNotFound,

    #[error("This provider account is already linked to another user")]
    AccountAlreadyLinked,

    #[error("Cannot unlink the last authentication account")]
    CannotUnlinkLastAccount,

    #[error("Provider account email does not match the user's email")]
    AccountEmailMismatch,

    #[error("Account linking transaction is invalid")]
    InvalidAccountLinkTransaction,

    #[error("Account linking transaction has expired")]
    AccountLinkTransactionExpired,

    #[error("The original session is no longer valid")]
    AccountLinkSessionInvalid,

    #[error("The provider did not return a valid identity")]
    InvalidProviderIdentity,

    #[error("The provider does not support token refresh")]
    TokenRefreshUnsupported,

    #[error("The account does not have a refresh token")]
    RefreshTokenMissing,

    // -------------------- Passwords --------------------
    #[error("Invalid password")]
    InvalidPassword,

    #[error("Failed to hash password")]
    PasswordHashingFailed,

    #[error("Failed to verify password")]
    PasswordVerificationFailed,

    #[error("Password is required")]
    PasswordRequired,

    #[error("Credential account was not found")]
    CredentialAccountNotFound,

    #[error("Password is already set")]
    PasswordAlreadySet,

    #[error("Password reset is disabled")]
    PasswordResetDisabled,

    #[error("Could not deliver password reset email")]
    PasswordResetDeliveryFailed(Box<dyn std::error::Error + Send + Sync>),

    // -------------------- Sessions --------------------
    #[error("Session is not fresh")]
    SessionNotFresh,

    // -------------------- OAuth --------------------
    #[error("OAuth provider was not found: {0}")]
    ProviderNotFound(String),

    #[error("OAuth provider initialization failed")]
    ProviderInitialization,

    #[error("OAuth client was not found")]
    ProviderClientMissing,

    #[error("OAuth operation failed: {0}")]
    OAuthOperationFailed(String),

    // -------------------- Email Verification --------------------
    #[error("Email verification is disabled")]
    EmailVerificationDisabled,

    #[error("The new email address is the same as the current email address")]
    EmailUnchanged,

    #[error("Email change confirmation sender is not configured")]
    ChangeEmailSenderMissing,

    #[error("Verification token is invalid")]
    InvalidVerificationToken,

    #[error("Verification token has expired")]
    VerificationExpired,

    #[error("Email verification sender is not configured")]
    EmailVerificationSenderMissing,

    #[error("Failed to send verification email")]
    VerificationEmailDeliveryFailed,

    // -------------------- Database --------------------
    #[error("Database operation failed: {0}")]
    Database(#[from] AuthDatabaseError),

    // -------------------- Store --------------------
    #[error("Authentication store operation failed: {0}")]
    Store(#[from] AuthrStoreError),
}
