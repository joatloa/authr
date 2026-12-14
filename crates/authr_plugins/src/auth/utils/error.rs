use thiserror::Error;

// -------------------- Errors --------------------

#[derive(Debug, Error)]
pub enum AuthUtilityError {
    #[error("Invalid request origin")]
    InvalidRequestOrigin,

    #[error("Invalid callback URL")]
    InvalidCallbackUrl,

    #[error("Database operation failed")]
    DatabaseError,

    #[error("Refresh token missing")]
    RefreshTokenMissing,

    #[error("Provider client missing")]
    ProviderClientMissing,

    #[error("{0}")]
    OAuthOperationFailed(String),

    #[error("Account-linking session is invalid")]
    AccountLinkSessionInvalid,

    #[error("Session is not fresh")]
    SessionNotFresh,
}
