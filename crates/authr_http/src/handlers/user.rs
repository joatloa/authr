use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use serde::{Deserialize, Deserializer};
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::user::{
    DeleteUserInput, UpdateUserInput, delete_user as delete_user_operation,
    update_user as update_user_operation,
};

use crate::{
    cookies::build_removal_session_cookie, error::ServerError,
    middleware::session::AuthenticatedSession,
};

// -------------------- Update User --------------------

#[derive(Debug, Deserialize)]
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

#[tracing::instrument(name = "auth.update_user", skip_all)]
pub async fn update_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<UpdateUserRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Update User
    let user = update_user_operation(
        &ctx,
        UpdateUserInput {
            user_id: authenticated.user.id.to_string(),
            name: body.name.clone(),
            image: body.image.clone(),
        },
    )
    .await?;

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "emailVerified": user.email_verified,
            "image": user.image,
        },
    })))
}

// -------------------- Delete User --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserRequest {
    /// Current password, required when the user has a credential password.
    pub password: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user", skip_all)]
pub async fn delete_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<DeleteUserRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Delete User
    delete_user_operation(
        &ctx,
        DeleteUserInput {
            user_id: authenticated.user.id.to_string(),
            session_token: authenticated.token,
            password: body.password.clone(),
        },
    )
    .await?;

    // ----- Clear Session Cookie
    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
        })))
}

// -------------------- Helpers --------------------

fn get_authenticated_session(req: &HttpRequest) -> Result<AuthenticatedSession, ServerError> {
    req.extensions()
        .get::<AuthenticatedSession>()
        .cloned()
        .ok_or(ServerError::Internal)
}
