use std::fmt;

use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    utils::{get_authenticated_session, needs_token_refresh, refresh_account},
};

// -------------------- Constants --------------------

pub const ACCOUNT_INFO_PATH: &str = "/account-info";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountInfoRequest {
    /// The linked account ID.
    pub account_id: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfoResponse {
    pub id: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub image: Option<String>,
    pub email_verified: bool,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum AccountInfoError {
    Unauthenticated,
    AccountNotFound,
    InvalidProviderIdentity,
    ProviderClientMissing,
    DatabaseError,
    TokenRefreshFailed,
    OAuthOperationFailed,
}

impl AccountInfoError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated | Self::InvalidProviderIdentity => StatusCode::UNAUTHORIZED,
            Self::AccountNotFound => StatusCode::NOT_FOUND,
            Self::ProviderClientMissing | Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::TokenRefreshFailed | Self::OAuthOperationFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for AccountInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::AccountNotFound => "Account not found",
            Self::InvalidProviderIdentity => "Invalid provider identity",
            Self::ProviderClientMissing => "Provider client not found",
            Self::DatabaseError => "Failed to retrieve account information",
            Self::TokenRefreshFailed => "Failed to refresh provider access token",
            Self::OAuthOperationFailed => "OAuth provider operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for AccountInfoError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = ACCOUNT_INFO_PATH,
    operation_id = "accountInfo",
    tag = "Accounts",
    description = "Retrieve user information from the OAuth provider.",
    params(
        ("accountId" = String, Query, description = "The linked account ID.")
    ),
    responses(
        (status = 200, description = "Provider account information retrieved.", body = AccountInfoResponse),
        (status = 401, description = "Authentication is missing or the provider identity is invalid.", body = ErrorResponse),
        (status = 404, description = "The linked account was not found.", body = ErrorResponse),
        (status = 500, description = "A database operation failed or the provider client is unavailable.", body = ErrorResponse),
        (status = 502, description = "Provider token refresh or OAuth operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.account_info", skip_all, err)]
pub async fn account_info<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: extract::Query<AccountInfoRequest>,
) -> Result<HttpResponse, AccountInfoError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(AccountInfoError::Unauthenticated)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let mut account = store
        .find_account_by_id(&query.account_id)
        .await
        .map_err(|_| AccountInfoError::DatabaseError)?
        .filter(|account| account.user_id == user_id)
        .ok_or(AccountInfoError::AccountNotFound)?;

    // ----- Refresh Access Token if Needed
    if needs_token_refresh(&account) {
        refresh_account(&store, &plugin_ctx, &mut account, false)
            .await
            .map_err(|_| AccountInfoError::TokenRefreshFailed)?;
    }

    // ----- Retrieve Provider User Information
    let access_token = account
        .access_token
        .as_deref()
        .ok_or(AccountInfoError::InvalidProviderIdentity)?;

    let oauth = plugin_ctx
        .oauth2_client(&account.provider_id)
        .ok_or(AccountInfoError::ProviderClientMissing)?;

    let provider_user = oauth
        .get_user_info(access_token)
        .await
        .map_err(|_| AccountInfoError::OAuthOperationFailed)?;

    tracing::debug!(
        user_id = %user_id,
        account_id = %query.account_id,
        "Retrieved provider account information"
    );

    // ----- Build Response
    Ok(HttpResponse::Ok().json(AccountInfoResponse {
        id: provider_user.id,
        name: provider_user.name,
        email: provider_user.email,
        image: provider_user.image,
        email_verified: provider_user.email_verified,
    }))
}
