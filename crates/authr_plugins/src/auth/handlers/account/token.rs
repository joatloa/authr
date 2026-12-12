use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract};
use utoipa::ToSchema;

use authr_core::{AuthrDatabase, GlobalContext};

use crate::auth::{
    AuthPluginContext,
    database::operations::AuthDatabaseOperations,
    error::ServerError,
    middleware::get_authenticated_session,
    utils::helpers::{needs_token_refresh, parse_scopes, refresh_account},
};

// -------------------- Get Access Token --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountTokenRequest {
    pub account_id: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GetAccessTokenResponse {
    pub access_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub id_token: Option<String>,
    pub scopes: Option<Vec<String>>,
}

#[utoipa::path(
    post,
    path = "/get-access-token",
    tag = "Accounts",
    description = "Get an account access token, refreshing it when necessary.",
    request_body = AccountTokenRequest,
    responses(
        (status = 200, description = "Access token retrieved.", body = GetAccessTokenResponse)
    )
)]
#[tracing::instrument(name = "auth.get_access_token", skip_all, err)]
pub async fn get_access_token<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<AccountTokenRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let store = &global_ctx.database;
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == user_id)
        .ok_or(ServerError::AccountNotFound)?;

    // ----- Refresh Access Token if Needed
    if needs_token_refresh(&account) {
        refresh_account(store, &plugin_ctx, &mut account, false).await?;
    }

    // ----- Build Response
    Ok(HttpResponse::Ok().json(GetAccessTokenResponse {
        access_token: account.access_token,
        access_token_expires_at: account.access_token_expires_at,
        id_token: account.id_token,
        scopes: account.scope.as_deref().map(parse_scopes),
    }))
}

// -------------------- Refresh Token --------------------

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RefreshTokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub scopes: Option<Vec<String>>,
}

#[utoipa::path(
    post,
    path = "/refresh-token",
    tag = "Accounts",
    description = "Refresh the OAuth tokens for a linked account.",
    request_body = AccountTokenRequest,
    responses(
        (status = 200, description = "OAuth tokens refreshed.", body = RefreshTokenResponse)
    )
)]
#[tracing::instrument(name = "auth.refresh_token", skip_all, err)]
pub async fn refresh_token<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<AccountTokenRequest>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let store = &global_ctx.database;
    let mut account = store
        .find_account_by_id(&body.account_id)
        .await?
        .filter(|account| account.user_id == user_id)
        .ok_or(ServerError::AccountNotFound)?;

    // ----- Refresh Account Tokens
    refresh_account(store, &plugin_ctx, &mut account, true).await?;

    let access_token = account
        .access_token
        .take()
        .ok_or(ServerError::InvalidProviderIdentity)?;

    tracing::info!(user_id = %user_id, account_id = %body.account_id, "OAuth account tokens refreshed successfully");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(RefreshTokenResponse {
        access_token: access_token,
        refresh_token: account.refresh_token,
        access_token_expires_at: account.access_token_expires_at,
        scopes: account.scope.as_deref().map(parse_scopes),
    }))
}
