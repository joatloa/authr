use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    database::operations::AuthDatabaseOperations,
    handlers::ErrorResponse,
    utils::{get_authenticated_session, parse_scopes},
};

// -------------------- Constants --------------------

pub const LIST_ACCOUNTS_PATH: &str = "/list-accounts";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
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

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListAccountsResponse {
    pub accounts: Vec<AccountResponse>,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum ListAccountsError {
    Unauthenticated,
    DatabaseError,
}

impl ListAccountsError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ListAccountsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::DatabaseError => "Failed to retrieve linked accounts",
        };

        f.write_str(message)
    }
}

impl ToResponse for ListAccountsError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    get,
    path = LIST_ACCOUNTS_PATH,
    operation_id = "listUserAccounts",
    tag = "Accounts",
    description = "List all accounts linked to the authenticated user.",
    responses(
        (status = 200, description = "Successfully retrieved linked accounts.", body = ListAccountsResponse),
        (status = 401, description = "Authentication is required.", body = ErrorResponse),
        (status = 500, description = "Failed to retrieve linked accounts.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.list_accounts", skip_all, err)]
pub async fn list_accounts<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
) -> Result<HttpResponse, ListAccountsError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(ListAccountsError::Unauthenticated)?;

        authenticated.user.id.to_string()
    };

    // ----- Retrieve Linked Accounts
    let accounts = store
        .find_accounts_by_user_id(&user_id)
        .await
        .map_err(|_| ListAccountsError::DatabaseError)?;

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
