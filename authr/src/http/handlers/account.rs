use actix_web::{HttpMessage, HttpRequest, HttpResponse, Responder, web};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    core::{
        auth::AuthrContext,
        oauth::{OAuthProvider, types::TokenResponse},
        types::Account,
    },
    database::store::AuthDatabase,
    http::middleware::session::AuthenticatedSession,
};

// -------------------- List Accounts - GET "/list-accounts" --------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: Uuid,
    pub provider_id: String,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
    pub account_id: String,
    pub user_id: Uuid,
    pub scopes: Vec<String>,
}

#[tracing::instrument(name = "auth.list_accounts", skip_all)]
pub async fn list_accounts<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
) -> impl Responder {
    // ----- Extract authenticated user
    let Some(user_id) = authenticated_user_id(&req) else {
        return HttpResponse::Unauthorized().finish();
    };

    // ----- Retrieve linked accounts
    match ctx
        .store()
        .find_accounts_by_user_id(&user_id.to_string())
        .await
    {
        Ok(accounts) => {
            tracing::debug!(
                user_id = %user_id,
                account_count = accounts.len(),
                "Retrieved user accounts"
            );

            HttpResponse::Ok().json(
                accounts
                    .into_iter()
                    .map(account_summary)
                    .collect::<Vec<_>>(),
            )
        }
        Err(error) => {
            tracing::error!(error = %error, "Failed to list user accounts");

            HttpResponse::InternalServerError()
                .json(json!({"message": "Failed to retrieve accounts"}))
        }
    }
}

// -------------------- Link Social Account - POST "/link-social" --------------------

// TODO: Add Handler

// -------------------- Unlink Account - POST "/unlink-account" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkAccountRequest {
    pub account_id: String,
}

#[tracing::instrument(name = "auth.unlink_account", skip_all)]
pub async fn unlink_account<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<UnlinkAccountRequest>,
) -> impl Responder {
    // ----- Extract request data
    let UnlinkAccountRequest { account_id } = body.into_inner();

    // ----- Extract authenticated user
    let Some(user_id) = authenticated_user_id(&req) else {
        return HttpResponse::Unauthorized().finish();
    };

    // ----- Retrieve linked accounts
    let accounts = match ctx
        .store()
        .find_accounts_by_user_id(&user_id.to_string())
        .await
    {
        Ok(accounts) => accounts,
        Err(error) => {
            tracing::error!(error = %error, "Failed to retrieve accounts before unlinking");
            return HttpResponse::InternalServerError().finish();
        }
    };

    // ----- Find account to unlink
    let Some(account) = accounts
        .iter()
        .find(|account| account.id.to_string() == account_id)
    else {
        return HttpResponse::BadRequest().json(json!({"message": "Account not found"}));
    };

    // ----- Prevent unlinking the last account
    if accounts.len() <= 1 {
        return HttpResponse::BadRequest()
            .json(json!({"message": "Cannot unlink the last account"}));
    }

    let account_id = account.id.to_string();

    // ----- Delete linked account
    match ctx.store().delete_account_by_id(&account_id).await {
        Ok(true) => {
            tracing::info!(
                account_id = %account_id,
                user_id = %user_id,
                "Account unlinked"
            );

            HttpResponse::Ok().json(json!({"status": true}))
        }
        Ok(false) => HttpResponse::BadRequest().json(json!({"message": "Account not found"})),
        Err(error) => {
            tracing::error!(error = %error, "Failed to unlink account");
            HttpResponse::InternalServerError().finish()
        }
    }
}

// -------------------- Get Access Token - POST "/get-access-token" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountTokenRequest {
    pub account_id: String,
}

#[tracing::instrument(name = "auth.get_access_token", skip_all)]
pub async fn get_access_token<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<AccountTokenRequest>,
) -> impl Responder {
    // ----- Extract request data
    let AccountTokenRequest { account_id } = body.into_inner();

    // ----- Retrieve linked account
    let account = match resolve_account(&req, &ctx, &account_id).await {
        Ok(account) => account,
        Err(response) => return response,
    };

    // ----- Refresh access token if necessary
    let (account, tokens) = match refresh_account(&ctx, account, false).await {
        Ok(result) => result,
        Err(response) => return response,
    };

    // ----- Retrieve access token
    let Some(access_token) = account.access_token else {
        return HttpResponse::BadRequest().json(json!({
            "message": "Access token not found",
            "code": "ACCESS_TOKEN_NOT_FOUND"
        }));
    };

    // ----- Return access token
    HttpResponse::Ok().json(json!({
        "accessToken": access_token,
        "accessTokenExpiresAt": account.access_token_expires_at,
        "idToken": tokens.and_then(|tokens| tokens.id_token).or(account.id_token),
        "scopes": parse_scopes(account.scope.as_deref()),
    }))
}

// -------------------- Refresh Token - POST "/refresh-token" --------------------

#[tracing::instrument(name = "auth.refresh_token", skip_all)]
pub async fn refresh_token<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<AccountTokenRequest>,
) -> impl Responder {
    // ----- Extract request data
    let AccountTokenRequest { account_id } = body.into_inner();

    // ----- Retrieve linked account
    let account = match resolve_account(&req, &ctx, &account_id).await {
        Ok(account) => account,
        Err(response) => return response,
    };

    // ----- Check refresh token availability
    if account.refresh_token.is_none() {
        return HttpResponse::BadRequest().json(json!({
            "message": "Refresh token not found",
            "code": "REFRESH_TOKEN_NOT_FOUND"
        }));
    }

    // ----- Refresh access token
    let (account, tokens) = match refresh_account(&ctx, account, true).await {
        Ok(result) => result,
        Err(response) => return response,
    };

    let Some(tokens) = tokens else {
        return HttpResponse::BadRequest().json(json!({
            "message": "Token refresh was not performed",
            "code": "TOKEN_REFRESH_NOT_REQUIRED"
        }));
    };

    // ----- Return refreshed tokens
    HttpResponse::Ok().json(json!({
        "accessToken": tokens.access_token,
        "refreshToken": account.refresh_token,
        "accessTokenExpiresAt": account.access_token_expires_at,
        "refreshTokenExpiresAt": account.refresh_token_expires_at,
        "scope": account.scope,
        "idToken": account.id_token,
        "providerId": account.provider_id,
        "accountId": account.id,
    }))
}

// -------------------- Account Info - GET "/account-info" --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountInfoQuery {
    pub account_id: String,
}

#[tracing::instrument(name = "auth.account_info", skip_all)]
pub async fn account_info<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    query: web::Query<AccountInfoQuery>,
) -> impl Responder {
    // ----- Extract request data
    let AccountInfoQuery { account_id } = query.into_inner();

    // ----- Retrieve linked account
    let account = match resolve_account(&req, &ctx, &account_id).await {
        Ok(account) => account,
        Err(response) => return response,
    };

    // ----- Resolve OAuth provider
    let provider_id = account.provider_id.clone();

    let Some(provider) = ctx.config().social_providers.get(&provider_id) else {
        return HttpResponse::BadRequest().json(json!({
            "message": "Provider is not configured",
            "code": "PROVIDER_NOT_CONFIGURED"
        }));
    };

    // ----- Refresh access token if necessary
    let (account, tokens) = match refresh_account(&ctx, account, false).await {
        Ok(result) => result,
        Err(response) => return response,
    };

    // ----- Retrieve access token
    let Some(access_token) = account.access_token.clone() else {
        return HttpResponse::BadRequest().json(json!({
            "message": "Access token not found",
            "code": "ACCESS_TOKEN_NOT_FOUND"
        }));
    };

    // ----- Build provider token response
    let oauth_tokens = tokens.unwrap_or_else(|| TokenResponse {
        access_token,
        refresh_token: account.refresh_token.clone(),
        id_token: account.id_token.clone(),
        expires_in: account
            .access_token_expires_at
            .map(|expiry| (expiry - Utc::now()).num_seconds().max(0) as u64),
        scopes: parse_scopes(account.scope.as_deref()),
        token_type: Some("Bearer".to_string()),
    });

    // ----- Retrieve provider user information
    match provider.get_user_info(&oauth_tokens).await {
        Ok(user) => HttpResponse::Ok().json(json!({
            "user": {
                "name": user.name,
                "email": user.email,
                "image": user.image,
                "emailVerified": user.email_verified,
            },
            "data": {},
            "account": {
                "id": account.id,
                "providerId": account.provider_id,
                "accountId": account.account_id,
            },
        })),
        Err(error) => {
            tracing::error!(
                provider = %provider_id,
                error = %error,
                "Failed to retrieve account profile from provider"
            );

            HttpResponse::BadGateway().json(json!({
                "message": "Failed to retrieve provider user information"
            }))
        }
    }
}

// -------------------- Helpers --------------------

/// Retrieves the authenticated user's ID from the request extensions.
fn authenticated_user_id(req: &HttpRequest) -> Option<Uuid> {
    req.extensions()
        .get::<AuthenticatedSession>()
        .map(|authenticated| authenticated.user.id)
}

/// Retrieves an account belonging to the authenticated user.
async fn resolve_account<D: AuthDatabase + 'static>(
    req: &HttpRequest,
    ctx: &AuthrContext<D>,
    account_id: &str,
) -> Result<Account, HttpResponse> {
    // ----- Extract authenticated user
    let Some(user_id) = authenticated_user_id(req) else {
        return Err(HttpResponse::Unauthorized().finish());
    };

    // ----- Retrieve linked accounts
    let accounts = ctx
        .store()
        .find_accounts_by_user_id(&user_id.to_string())
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "Failed to retrieve user accounts");
            HttpResponse::InternalServerError().finish()
        })?;

    // ----- Find requested account
    accounts
        .into_iter()
        .find(|account| account.id.to_string() == account_id)
        .ok_or_else(|| HttpResponse::BadRequest().json(json!({"message": "Account not found"})))
}

/// Refreshes an account's access token when required.
///
/// Returns the updated account and the token response when a refresh
/// was performed. Otherwise, the original account and `None` are returned.
async fn refresh_account<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    mut account: Account,
    force: bool,
) -> Result<(Account, Option<TokenResponse>), HttpResponse> {
    // ----- Resolve OAuth provider
    let Some(provider) = ctx.config().social_providers.get(&account.provider_id) else {
        return Err(HttpResponse::BadRequest().json(json!({
            "message": "Provider is not configured",
            "code": "PROVIDER_NOT_CONFIGURED"
        })));
    };

    // ----- Check whether the access token needs refreshing
    let should_refresh = account
        .access_token_expires_at
        .is_none_or(|expiry| expiry <= Utc::now() + Duration::seconds(5));

    if !force && !should_refresh {
        return Ok((account, None));
    }

    // ----- Retrieve refresh token
    let Some(refresh_token) = account.refresh_token.clone() else {
        return Ok((account, None));
    };

    // ----- Request refreshed tokens
    let tokens = provider
        .refresh_access_token(&refresh_token)
        .await
        .map_err(|error| {
            tracing::error!(
                provider = %account.provider_id,
                error = %error,
                "Failed to refresh provider access token"
            );

            HttpResponse::BadGateway().json(json!({
                "message": "Failed to refresh access token",
                "code": "FAILED_TO_REFRESH_ACCESS_TOKEN"
            }))
        })?;

    // ----- Update account tokens
    account.access_token = Some(tokens.access_token.clone());
    account.refresh_token = tokens.refresh_token.clone().or(account.refresh_token);
    account.access_token_expires_at = tokens
        .expires_in
        .and_then(|seconds| i64::try_from(seconds).ok())
        .map(|seconds| Utc::now() + Duration::seconds(seconds))
        .or(account.access_token_expires_at);
    account.id_token = tokens.id_token.clone().or(account.id_token);

    // ----- Persist updated account
    let account = ctx
        .store()
        .update_account(account)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "Failed to persist refreshed provider tokens");
            HttpResponse::InternalServerError().finish()
        })?
        .ok_or_else(|| HttpResponse::BadRequest().json(json!({"message": "Account not found"})))?;

    Ok((account, Some(tokens)))
}

/// Converts the stored comma-separated scopes into a list.
fn parse_scopes(scopes: Option<&str>) -> Vec<String> {
    scopes
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|scope| !scope.is_empty())
        .map(str::to_string)
        .collect()
}

/// Converts an account into its public response representation.
fn account_summary(account: Account) -> AccountSummary {
    AccountSummary {
        id: account.id,
        provider_id: account.provider_id,
        created_at: account.created_at,
        updated_at: account.updated_at,
        account_id: account.account_id,
        user_id: account.user_id,
        scopes: parse_scopes(account.scope.as_deref()),
    }
}
