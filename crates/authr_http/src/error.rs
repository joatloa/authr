use std::error::Error;

use actix_web::{HttpResponse, ResponseError, http::StatusCode};
use thiserror::Error;

use authr_core::{database::AuthDatabaseError, error::AuthrCoreError, store::AuthrStoreError};
use authr_oauth::OAuthError;

/// Errors encountered while handling HTTP authentication requests.
#[derive(Debug, Error)]
pub enum ServerError {
    // ----- Configuration
    #[error("Invalid authentication configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[error("{0} is disabled")]
    FeatureDisabled(&'static str),

    // ----- Validation
    #[error("Invalid email")]
    InvalidEmail,
    #[error("Invalid name")]
    InvalidName,
    #[error("Invalid password")]
    InvalidPassword,
    #[error("Invalid password reset token")]
    InvalidResetToken,
    #[error("Invalid callback URL")]
    InvalidCallbackUrl,
    #[error("Invalid request origin")]
    InvalidRequestOrigin,
    #[error("No fields to update")]
    NoFieldsToUpdate,

    // ----- Authentication
    #[error("Invalid credentials")]
    InvalidCredentials,
    #[error("Email address has not been verified")]
    EmailNotVerified,

    // ----- Users
    #[error("User already exists")]
    UserAlreadyExists,
    #[error("User not found")]
    UserNotFound,
    #[error("The new email address is the same as the current email address")]
    EmailUnchanged,

    // ----- Accounts
    #[error("Account not found")]
    AccountNotFound,
    #[error("Account is already linked to another user")]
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
    #[error("Provider returned an invalid identity")]
    InvalidProviderIdentity,
    #[error("Account has no refresh token")]
    RefreshTokenMissing,
    #[error("The provider does not support token refresh")]
    TokenRefreshUnsupported,

    // ----- Sessions
    #[error("Session is not fresh")]
    SessionNotFresh,

    // ----- Passwords
    #[error("Password reset sender is not configured")]
    PasswordResetSenderMissing,
    #[error("Failed to deliver password reset email")]
    PasswordResetDeliveryFailed(#[source] Box<dyn Error + Send + Sync>),
    #[error("Password is already set")]
    PasswordAlreadySet,
    #[error("Password hashing failed")]
    PasswordHashingFailed,
    #[error("Password verification failed")]
    PasswordVerificationFailed,

    // ----- OAuth
    #[error("OAuth provider not found")]
    ProviderNotFound,
    #[error("OAuth provider initialization failed")]
    ProviderInitialization,
    #[error("OAuth client not found")]
    ProviderClientMissing,
    #[error("OAuth authorization failed")]
    OAuthAuthorizationFailed,
    #[error("OAuth token exchange failed")]
    OAuthTokenExchangeFailed,
    #[error("OAuth user information retrieval failed")]
    OAuthUserInfoFailed,
    #[error("OAuth operation failed")]
    OAuth(#[source] OAuthError),

    // ----- Email Verification
    #[error("Email change confirmation sender is not configured")]
    ChangeEmailSenderMissing,
    #[error("Email verification sender is not configured")]
    EmailVerificationSenderMissing,
    #[error("Failed to send verification email")]
    VerificationEmailDeliveryFailed,
    #[error("Invalid email verification token")]
    InvalidVerificationToken,
    #[error("Email verification token has expired")]
    VerificationExpired,
    #[error("Email address does not match the authenticated user")]
    EmailMismatch,
    #[error("Email address is already verified")]
    EmailAlreadyVerified,

    // ----- Database
    #[error("Database operation failed")]
    Database(#[source] AuthDatabaseError),

    // ----- General
    #[error("Internal server error")]
    Internal,
}

// -------------------- Conversions --------------------

impl From<AuthDatabaseError> for ServerError {
    fn from(error: AuthDatabaseError) -> Self {
        Self::Database(error)
    }
}

impl From<OAuthError> for ServerError {
    fn from(error: OAuthError) -> Self {
        Self::OAuth(error)
    }
}

impl From<AuthrStoreError> for ServerError {
    fn from(error: AuthrStoreError) -> Self {
        match error {
            AuthrStoreError::Database(error) => Self::Database(error),
            AuthrStoreError::Crypto(_) => Self::Internal,
        }
    }
}

impl From<AuthrCoreError> for ServerError {
    fn from(error: AuthrCoreError) -> Self {
        match error {
            // General
            AuthrCoreError::InvalidConfiguration(message) => Self::InvalidConfiguration(message),
            AuthrCoreError::FeatureDisabled(feature) => Self::FeatureDisabled(feature),

            // Authentication
            AuthrCoreError::InvalidCredentials => Self::InvalidCredentials,
            AuthrCoreError::EmailNotVerified => Self::EmailNotVerified,
            AuthrCoreError::InvalidCallbackUrl => Self::InvalidCallbackUrl,
            AuthrCoreError::InvalidRequestOrigin => Self::InvalidRequestOrigin,

            // Users
            AuthrCoreError::UserNotFound => Self::UserNotFound,
            AuthrCoreError::UserAlreadyExists => Self::UserAlreadyExists,
            AuthrCoreError::InvalidEmail => Self::InvalidEmail,
            AuthrCoreError::InvalidName => Self::InvalidName,
            AuthrCoreError::NoFieldsToUpdate => Self::NoFieldsToUpdate,

            // Accounts
            AuthrCoreError::AccountNotFound => Self::AccountNotFound,
            AuthrCoreError::AccountAlreadyLinked => Self::AccountAlreadyLinked,
            AuthrCoreError::CannotUnlinkLastAccount => Self::CannotUnlinkLastAccount,
            AuthrCoreError::AccountEmailMismatch => Self::AccountEmailMismatch,
            AuthrCoreError::InvalidAccountLinkTransaction => Self::InvalidAccountLinkTransaction,
            AuthrCoreError::AccountLinkTransactionExpired => Self::AccountLinkTransactionExpired,
            AuthrCoreError::AccountLinkSessionInvalid => Self::AccountLinkSessionInvalid,
            AuthrCoreError::InvalidProviderIdentity => Self::InvalidProviderIdentity,
            AuthrCoreError::TokenRefreshUnsupported => Self::TokenRefreshUnsupported,
            AuthrCoreError::RefreshTokenMissing => Self::RefreshTokenMissing,

            // Passwords
            AuthrCoreError::InvalidPassword | AuthrCoreError::PasswordRequired => {
                Self::InvalidPassword
            }
            AuthrCoreError::PasswordResetSenderMissing => Self::PasswordResetSenderMissing,
            AuthrCoreError::PasswordHashingFailed => Self::PasswordHashingFailed,
            AuthrCoreError::PasswordVerificationFailed => Self::PasswordVerificationFailed,
            AuthrCoreError::CredentialAccountNotFound => Self::InvalidCredentials,
            AuthrCoreError::PasswordAlreadySet => Self::PasswordAlreadySet,
            AuthrCoreError::PasswordResetDeliveryFailed(error) => {
                Self::PasswordResetDeliveryFailed(error)
            }

            // Sessions
            AuthrCoreError::SessionNotFresh => Self::SessionNotFresh,

            // OAuth
            AuthrCoreError::ProviderNotFound(_) => Self::ProviderNotFound,
            AuthrCoreError::ProviderInitialization => Self::ProviderInitialization,
            AuthrCoreError::ProviderClientMissing => Self::ProviderClientMissing,
            AuthrCoreError::OAuthOperationFailed(_) => Self::OAuthAuthorizationFailed,

            // Email Verification
            AuthrCoreError::EmailUnchanged => Self::EmailUnchanged,
            AuthrCoreError::ChangeEmailSenderMissing => Self::ChangeEmailSenderMissing,
            AuthrCoreError::InvalidVerificationToken => Self::InvalidVerificationToken,
            AuthrCoreError::VerificationExpired => Self::VerificationExpired,
            AuthrCoreError::EmailVerificationSenderMissing => Self::EmailVerificationSenderMissing,
            AuthrCoreError::VerificationEmailDeliveryFailed => Self::Internal,

            // Database
            AuthrCoreError::Database(error) => Self::Database(error),

            // Store
            AuthrCoreError::Store(AuthrStoreError::Database(error)) => Self::Database(error),
            AuthrCoreError::Store(AuthrStoreError::Crypto(_)) => Self::Internal,
        }
    }
}

// -------------------- Actix Integration --------------------

impl ResponseError for ServerError {
    fn status_code(&self) -> StatusCode {
        match self {
            // 400 Bad Request
            Self::InvalidEmail
            | Self::InvalidName
            | Self::InvalidPassword
            | Self::InvalidResetToken
            | Self::InvalidCallbackUrl
            | Self::InvalidRequestOrigin
            | Self::NoFieldsToUpdate
            | Self::PasswordAlreadySet
            | Self::InvalidAccountLinkTransaction
            | Self::AccountEmailMismatch
            | Self::InvalidVerificationToken
            | Self::EmailMismatch
            | Self::EmailAlreadyVerified
            | Self::EmailUnchanged => StatusCode::BAD_REQUEST,

            // 401 Unauthorized
            Self::InvalidCredentials
            | Self::EmailNotVerified
            | Self::SessionNotFresh
            | Self::AccountLinkSessionInvalid => StatusCode::UNAUTHORIZED,

            // 403 Forbidden
            Self::FeatureDisabled(_) | Self::CannotUnlinkLastAccount => StatusCode::FORBIDDEN,

            // 404 Not Found
            Self::UserNotFound | Self::AccountNotFound | Self::ProviderNotFound => {
                StatusCode::NOT_FOUND
            }

            // 409 Conflict
            Self::UserAlreadyExists | Self::AccountAlreadyLinked => StatusCode::CONFLICT,

            // 410 Gone
            Self::AccountLinkTransactionExpired | Self::VerificationExpired => StatusCode::GONE,

            // 501 Not Implemented
            Self::TokenRefreshUnsupported => StatusCode::NOT_IMPLEMENTED,

            // 500 Internal Server Error
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code()).json(serde_json::json!({
            "error": self.to_string()
        }))
    }
}
