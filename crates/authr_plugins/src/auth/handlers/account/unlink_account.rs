use std::fmt;

use serde::{Deserialize, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const UNLINK_ACCOUNT_PATH: &str = "/unlink-account";

// -------------------- Types --------------------

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkAccountRequest {
    pub account_id: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UnlinkAccountResponse {
    pub success: bool,
}

// -------------------- Errors --------------------

#[derive(Debug, Serialize, Deserialize)]
pub enum UnlinkAccountError {
    Unauthenticated,
    AccountNotFound,
    DatabaseError,
    CannotUnlinkLastAccount,
}

impl UnlinkAccountError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::AccountNotFound => StatusCode::NOT_FOUND,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::CannotUnlinkLastAccount => StatusCode::FORBIDDEN,
        }
    }
}

impl fmt::Display for UnlinkAccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::AccountNotFound => "Account not found",
            Self::DatabaseError => "Failed to unlink account",
            Self::CannotUnlinkLastAccount => "Cannot unlink the last account",
        };

        f.write_str(message)
    }
}

impl ToResponse for UnlinkAccountError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    post,
    path = UNLINK_ACCOUNT_PATH,
    operation_id = "unlinkAccount",
    tag = "Accounts",
    description = "Unlink a social account from the authenticated user.",
    request_body = UnlinkAccountRequest,
    responses(
        (status = 200, description = "Account unlink operation completed.", body = UnlinkAccountResponse),
        (status = 401, description = "Authentication is required.", body = ErrorResponse),
        (status = 403, description = "The last linked account cannot be unlinked.", body = ErrorResponse),
        (status = 404, description = "The linked account was not found.", body = ErrorResponse),
        (status = 500, description = "A database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.unlink_account", skip_all, err)]
pub async fn unlink_account<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<UnlinkAccountRequest>,
) -> Result<HttpResponse, UnlinkAccountError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let config = &plugin_ctx.config;

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(UnlinkAccountError::Unauthenticated)?;

        authenticated.user.id
    };

    // ----- Retrieve Account
    let account = store
        .find_account_by_id(&body.account_id)
        .await
        .map_err(|_| UnlinkAccountError::DatabaseError)?
        .filter(|account| account.user_id == user_id)
        .ok_or(UnlinkAccountError::AccountNotFound)?;

    // ----- Validate Account Unlinking
    let accounts = store
        .find_accounts_by_user_id(&user_id.to_string())
        .await
        .map_err(|_| UnlinkAccountError::DatabaseError)?;

    if !config.security.account.allow_unlinking_all && accounts.len() <= 1 {
        return Err(UnlinkAccountError::CannotUnlinkLastAccount);
    }

    // ----- Delete Account
    let success = store
        .delete_account_by_id(&account.id.to_string())
        .await
        .map_err(|_| UnlinkAccountError::DatabaseError)?;

    if success {
        tracing::info!(
            user_id = %user_id,
            account_id = %body.account_id,
            "Social account unlinked successfully"
        );
    } else {
        tracing::warn!(
            user_id = %user_id,
            account_id = %body.account_id,
            "Social account could not be unlinked"
        );
    }

    // ----- Build Response
    Ok(HttpResponse::Ok().json(UnlinkAccountResponse { success }))
}
