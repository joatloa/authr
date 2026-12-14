use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    utils::{get_authenticated_session, parse_scopes, refresh_account},
};

// -------------------- Constants --------------------

pub const REFRESH_TOKEN_PATH: &str = "/refresh-token";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RefreshTokenRequest {
    pub account_id: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RefreshTokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub scopes: Option<Vec<String>>,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum RefreshTokenError {
    Unauthenticated,
    AccountNotFound,
    DatabaseError,
    TokenRefreshFailed,
    InvalidProviderIdentity,
}

impl RefreshTokenError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::InvalidProviderIdentity => StatusCode::UNAUTHORIZED,
            Self::AccountNotFound => StatusCode::NOT_FOUND,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::TokenRefreshFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for RefreshTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::AccountNotFound => "Account not found",
            Self::DatabaseError => "Failed to retrieve account information",
            Self::TokenRefreshFailed => "Failed to refresh OAuth tokens",
            Self::InvalidProviderIdentity => "Invalid provider identity",
        };

        f.write_str(message)
    }
}

impl ToResponse for RefreshTokenError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = REFRESH_TOKEN_PATH,
    operation_id = "refreshToken",
    tag = "Accounts",
    description = "Refresh the OAuth tokens for a linked account.",
    request_body = RefreshTokenRequest,
    responses(
        (status = 200, description = "OAuth tokens refreshed.", body = RefreshTokenResponse),
        (status = 401, description = "Authentication is missing or the provider identity is invalid.", body = ErrorResponse),
        (status = 404, description = "The linked account was not found.", body = ErrorResponse),
        (status = 500, description = "A database operation failed.", body = ErrorResponse),
        (status = 502, description = "Refreshing the OAuth tokens failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.refresh_token", skip_all, err)]
pub async fn refresh_token<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<RefreshTokenRequest>,
) -> Result<HttpResponse, RefreshTokenError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(RefreshTokenError::Unauthenticated)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await
        .map_err(|_| RefreshTokenError::DatabaseError)?
        .filter(|account| account.user_id == user_id)
        .ok_or(RefreshTokenError::AccountNotFound)?;

    // ----- Refresh Account Tokens
    refresh_account(&store, &plugin_ctx, &mut account, true)
        .await
        .map_err(|_| RefreshTokenError::TokenRefreshFailed)?;

    let access_token = account
        .access_token
        .take()
        .ok_or(RefreshTokenError::InvalidProviderIdentity)?;

    tracing::info!(
        user_id = %user_id,
        account_id = %body.account_id,
        "OAuth account tokens refreshed successfully"
    );

    // ----- Build Response
    Ok(HttpResponse::Ok().json(RefreshTokenResponse {
        access_token,
        refresh_token: account.refresh_token,
        access_token_expires_at: account.access_token_expires_at,
        scopes: account.scope.as_deref().map(parse_scopes),
    }))
}
