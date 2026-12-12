use serde::{Deserialize, Deserializer, Serialize};
use uniroute::{HttpRequest, HttpResponse, extract};
use utoipa::ToSchema;

use authr_core::{AuthrDatabase, GlobalContext};

use crate::auth::{
    AuthPluginContext, database::operations::AuthDatabaseOperations, error::ServerError,
    middleware::get_authenticated_session, types::User,
};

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

#[derive(Debug, Serialize, ToSchema)]
pub struct UpdateUserResponse {
    pub user: User,
}

#[utoipa::path(
    patch,
    path = "/update-user",
    operation_id = "updateUser",
    tag = "Authentication",
    description = "Updates the authenticated user's display name and/or profile image.",
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "User successfully updated.", body = UpdateUserResponse)
    )
)]
#[tracing::instrument(name = "auth.update_user", skip_all)]
pub async fn update_user<D>(
    req: HttpRequest,
    global_ctx: extract::Data<GlobalContext<D>>,
    plugin_ctx: extract::Data<AuthPluginContext>,
    body: extract::Json<UpdateUserRequest>,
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

    // ----- Validate update fields
    if body.name.is_none() && body.image.is_none() {
        return Err(ServerError::NoFieldsToUpdate.into());
    }
    if let Some(name) = body.name.as_deref()
        && !plugin_ctx.is_name_valid(name)
    {
        return Err(ServerError::InvalidName.into());
    }

    // ----- Load user
    let store = &global_ctx.database;
    let mut user = store
        .find_user_by_id(&user_id)
        .await?
        .ok_or(ServerError::UserNotFound)?;

    // ----- Update user
    if let Some(name) = body.name.clone() {
        user.name = name;
    }
    if let Some(image) = body.image.clone() {
        user.image = image;
    }

    let user = store
        .update_user(user)
        .await?
        .ok_or(ServerError::UserNotFound)?;

    tracing::info!(user_id = %user.id, "User updated");

    // ----- Build response
    Ok(HttpResponse::Ok().json(UpdateUserResponse { user }))
}
