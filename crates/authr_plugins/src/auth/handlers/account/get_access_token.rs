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
    utils::{get_authenticated_session, needs_token_refresh, parse_scopes, refresh_account},
};

// -------------------- Constants --------------------

pub const GET_ACCESS_TOKEN_PATH: &str = "/get-access-token";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetAccessTokenRequest {
    pub account_id: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GetAccessTokenResponse {
    pub access_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub id_token: Option<String>,
    pub scopes: Option<Vec<String>>,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum GetAccessTokenError {
    Unauthenticated,
    AccountNotFound,
    DatabaseError,
    TokenRefreshFailed,
}

impl GetAccessTokenError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::AccountNotFound => StatusCode::NOT_FOUND,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::TokenRefreshFailed => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for GetAccessTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::AccountNotFound => "Account not found",
            Self::DatabaseError => "Failed to retrieve account information",
            Self::TokenRefreshFailed => "Failed to refresh access token",
        };

        f.write_str(message)
    }
}

impl ToResponse for GetAccessTokenError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = GET_ACCESS_TOKEN_PATH,
    operation_id = "getAccessToken",
    tag = "Accounts",
    description = "Get an account access token, refreshing it when necessary.",
    request_body = GetAccessTokenRequest,
    responses(
        (status = 200, description = "Access token retrieved.", body = GetAccessTokenResponse),
        (status = 401, description = "Authentication is missing or invalid.", body = ErrorResponse),
        (status = 404, description = "The account was not found.", body = ErrorResponse),
        (status = 500, description = "A database operation failed.", body = ErrorResponse),
        (status = 502, description = "Refreshing the access token failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.get_access_token", skip_all, err)]
pub async fn get_access_token<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<GetAccessTokenRequest>,
) -> Result<HttpResponse, GetAccessTokenError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(GetAccessTokenError::Unauthenticated)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await
        .map_err(|_| GetAccessTokenError::DatabaseError)?
        .filter(|account| account.user_id == user_id)
        .ok_or(GetAccessTokenError::AccountNotFound)?;

    // ----- Refresh Access Token if Needed
    if needs_token_refresh(&account) {
        refresh_account(&store, &plugin_ctx, &mut account, false)
            .await
            .map_err(|_| GetAccessTokenError::TokenRefreshFailed)?;
    }

    // ----- Build Response
    Ok(HttpResponse::Ok().json(GetAccessTokenResponse {
        access_token: account.access_token,
        access_token_expires_at: account.access_token_expires_at,
        id_token: account.id_token,
        scopes: account.scope.as_deref().map(parse_scopes),
    }))
}
