use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use uniroute::{HttpRequest, HttpResponse, StatusCode, ToResponse, extract};
use utoipa::ToSchema;

use authr_core::AuthrPool;

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, handlers::ErrorResponse,
    types::User, utils::get_authenticated_session,
};

// -------------------- Constants --------------------

pub const UPDATE_USER_PATH: &str = "/update-user";

// -------------------- Types --------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// The new display name for the user.
    pub name: Option<String>,

    /// The new profile image URL. Pass `null` to remove it.
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    pub image: Option<Option<String>>,
}

/// Preserves the distinction between an omitted field and an explicit `null`.
fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UpdateUserResponse {
    pub user: User,
}

// -------------------- Errors --------------------

#[derive(Debug)]
pub enum UpdateUserError {
    Unauthenticated,
    NoFieldsToUpdate,
    InvalidName,
    UserNotFound,
    DatabaseError,
}

impl UpdateUserError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::NoFieldsToUpdate | Self::InvalidName => StatusCode::BAD_REQUEST,
            Self::UserNotFound => StatusCode::NOT_FOUND,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for UpdateUserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unauthenticated => "Authentication required",
            Self::NoFieldsToUpdate => "No fields to update",
            Self::InvalidName => "Invalid name",
            Self::UserNotFound => "User not found",
            Self::DatabaseError => "Database operation failed",
        };

        f.write_str(message)
    }
}

impl ToResponse for UpdateUserError {
    type Body = uniroute::types::BoxBody;

    fn to_response(self) -> uniroute::HttpResponse<Self::Body> {
        HttpResponse::build(self.status_code())
            .json(serde_json::json!({ "error": self.to_string() }))
    }
}

// -------------------- Handler --------------------

#[utoipa::path(
    patch,
    path = UPDATE_USER_PATH,
    operation_id = "updateUser",
    tag = "Authentication",
    description = "Updates the authenticated user's display name and/or profile image.",
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "User successfully updated.", body = UpdateUserResponse),
        (status = 400, description = "No fields to update or invalid name.", body = ErrorResponse),
        (status = 401, description = "Authentication required.", body = ErrorResponse),
        (status = 404, description = "User not found.", body = ErrorResponse),
        (status = 500, description = "Database operation failed.", body = ErrorResponse)
    )
)]
#[tracing::instrument(name = "auth.update_user", skip_all, err)]
pub async fn update_user<P>(
    req: HttpRequest,
    store: extract::Data<AuthrPool<P>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<UpdateUserRequest>,
) -> Result<HttpResponse, UpdateUserError>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    let body = body.into_inner();

    // ----- Get authenticated user
    let user_id = {
        let extensions = req.extensions();
        let authenticated =
            get_authenticated_session(&extensions).ok_or(UpdateUserError::Unauthenticated)?;

        authenticated.user.id.to_string()
    };

    // ----- Validate update fields
    if body.name.is_none() && body.image.is_none() {
        return Err(UpdateUserError::NoFieldsToUpdate);
    }

    if let Some(name) = body.name.as_deref()
        && !plugin_ctx.is_name_valid(name)
    {
        return Err(UpdateUserError::InvalidName);
    }

    // ----- Load user
    let mut user = store
        .find_user_by_id(&user_id)
        .await
        .map_err(|_| UpdateUserError::DatabaseError)?
        .ok_or(UpdateUserError::UserNotFound)?;

    // ----- Update user
    if let Some(name) = body.name {
        user.name = name;
    }

    if let Some(image) = body.image {
        user.image = image;
    }

    let user = store
        .update_user(user)
        .await
        .map_err(|_| UpdateUserError::DatabaseError)?
        .ok_or(UpdateUserError::UserNotFound)?;

    tracing::info!(user_id = %user.id, "User updated");

    // ----- Build response
    Ok(HttpResponse::Ok().json(UpdateUserResponse { user }))
}
