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

// -------------------- List Accounts  --------------------

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountResponse {
    pub id: String,
    pub provider_id: String,
    pub account_id: String,
    pub user_id: String,
    pub scopes: Option<Vec<String>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListAccountsResponse {
    pub accounts: Vec<AccountResponse>,
}

#[utoipa::path(
    get,
    path = "/list-accounts",
    operation_id = "listUserAccounts",
    tag = "Accounts",
    description = "List all accounts linked to the authenticated user.",
    responses(
        (status = 200, description = "Successfully retrieved linked accounts.", body = ListAccountsResponse)
    )
)]
#[tracing::instrument(name = "auth.list_accounts", skip_all, err)]
pub async fn list_accounts<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };

    // ----- Retrieve Linked Accounts
    let accounts = global_ctx
        .database
        .find_accounts_by_user_id(&user_id.to_string())
        .await?;

    tracing::debug!(account_count = accounts.len(), "Retrieved linked accounts");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(ListAccountsResponse {
        accounts: accounts
            .into_iter()
            .map(|account| AccountResponse {
                id: account.id.to_string(),
                provider_id: account.provider_id,
                account_id: account.account_id,
                user_id: account.user_id.to_string(),
                scopes: account.scope.as_deref().map(parse_scopes),
                created_at: account.created_at,
                updated_at: account.updated_at,
            })
            .collect(),
    }))
}

// -------------------- Account Info - GET "/account-info" --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountInfoQuery {
    pub account_id: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfoResponse {
    pub id: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub image: Option<String>,
    pub email_verified: bool,
}

#[utoipa::path(
    get,
    path = "/account-info",
    tag = "Accounts",
    description = "Retrieve user information from the OAuth provider.",
    params(
        ("accountId" = String, Query, description = "The linked account ID.")
    ),
    responses(
        (status = 200, description = "Provider account information retrieved.", body = AccountInfoResponse)
    )
)]
#[tracing::instrument(name = "auth.account_info", skip_all, err)]
pub async fn account_info<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    query: extract::Query<AccountInfoQuery>,
) -> Result<HttpResponse, ServerError>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    let store = &global_ctx.database;

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let mut account = global_ctx
        .database
        .find_account_by_id(&query.account_id)
        .await?
        .filter(|account| account.user_id == user_id)
        .ok_or(ServerError::AccountNotFound)?;

    // ----- Refresh Access Token if Needed
    if needs_token_refresh(&account) {
        refresh_account(store, &plugin_ctx, &mut account, false).await?;
    }

    // ----- Retrieve Provider User Information
    let access_token = account
        .access_token
        .as_deref()
        .ok_or(ServerError::InvalidProviderIdentity)?;

    let oauth = plugin_ctx
        .oauth2_client(&account.provider_id)
        .ok_or(ServerError::ProviderClientMissing)?;

    let provider_user = oauth
        .get_user_info(access_token)
        .await
        .map_err(|error| ServerError::OAuthOperationFailed(error.to_string()))?;

    tracing::debug!(user_id = %user_id, account_id = %query.account_id, "Retrieved provider account information");

    // ----- Build Response
    Ok(HttpResponse::Ok().json(AccountInfoResponse {
        id: provider_user.id,
        name: provider_user.name,
        email: provider_user.email,
        image: provider_user.image,
        email_verified: provider_user.email_verified,
    }))
}
