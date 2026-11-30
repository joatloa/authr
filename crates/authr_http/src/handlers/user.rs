use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use serde::{Deserialize, Deserializer};
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::user::{
    DeleteUserCallbackInput, DeleteUserInput, DeleteUserResult, UpdateUserInput,
    delete_user as delete_user_operation, delete_user_callback as delete_user_callback_operation,
    update_user as update_user_operation,
};

use crate::{
    cookies::build_removal_session_cookie, error::ServerError,
    middleware::session::AuthenticatedSession, utils::request_origin,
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
    /// Optional URL to redirect to after successful deletion.
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user", skip_all)]
pub async fn delete_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<DeleteUserRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Validate Callback URL
    if let Some(callback_url) = body.callback_url.as_deref()
        && !is_valid_delete_callback_url(&ctx, callback_url)
    {
        return Err(ServerError::InvalidCallbackUrl);
    }

    // ----- Delete User
    let result = delete_user_operation(
        &ctx,
        DeleteUserInput {
            user_id: authenticated.user.id.to_string(),
            session_token: authenticated.token,
            password: body.password.clone(),
            request_origin: request_origin(&ctx, &req)?,
            callback_url: body.callback_url.clone(),
        },
    )
    .await?;

    // ----- Build Response
    match result {
        DeleteUserResult::Deleted => Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!({
                "success": true,
            }))),
        DeleteUserResult::VerificationEmailSent => Ok(HttpResponse::Ok().json(json!({
            "success": true,
            "message": "Verification email sent",
        }))),
    }
}

// -------------------- Delete User Callback --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteUserCallbackRequest {
    pub token: String,
}

#[tracing::instrument(name = "auth.delete_user_callback", skip_all)]
pub async fn delete_user_callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    query: web::Query<DeleteUserCallbackRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let authenticated = get_authenticated_session(&req)?;

    // ----- Complete Account Deletion
    let result = delete_user_callback_operation(
        &ctx,
        DeleteUserCallbackInput {
            user_id: authenticated.user.id.to_string(),
            token: query.token.clone(),
        },
    )
    .await?;

    // ----- Redirect or Return Success
    if let Some(callback_url) = result.callback_url {
        if !is_valid_delete_callback_url(&ctx, &callback_url) {
            return Err(ServerError::InvalidCallbackUrl);
        }

        return Ok(HttpResponse::Found()
            .append_header((actix_web::http::header::LOCATION, callback_url))
            .cookie(build_removal_session_cookie())
            .finish());
    }

    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
        })))
}

// -------------------- Helpers --------------------

fn is_valid_delete_callback_url<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    callback_url: &str,
) -> bool {
    callback_url.starts_with('/') && !callback_url.starts_with("//")
        || ctx.config().base_url.is_allowed(callback_url)
}

fn get_authenticated_session(req: &HttpRequest) -> Result<AuthenticatedSession, ServerError> {
    req.extensions()
        .get::<AuthenticatedSession>()
        .cloned()
        .ok_or(ServerError::Internal)
}
