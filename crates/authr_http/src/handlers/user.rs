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
    cookies::{build_removal_session_cookie, get_authenticated_session},
    error::ServerError,
    utils::{request_origin, validate_callback_url},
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
    let user_id = get_authenticated_session(&req.extensions())?
        .user
        .id
        .to_string();

    // ----- Update User
    let user = update_user_operation(
        &ctx,
        UpdateUserInput {
            user_id,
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
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user", skip_all)]
pub async fn delete_user<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<DeleteUserRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Validate Callback URL
    let request_origin = request_origin(&ctx, &req)?;
    validate_callback_url(body.callback_url.as_deref(), &request_origin)?;

    // ----- Delete User
    let result = delete_user_operation(
        &ctx,
        DeleteUserInput {
            user_id,
            session_token,
            password: body.password.clone(),
            request_origin,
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
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.delete_user_callback", skip_all)]
pub async fn delete_user_callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    query: web::Query<DeleteUserCallbackRequest>,
) -> Result<HttpResponse, ServerError> {
    // ----- Retrieve Authenticated Session
    let user_id = get_authenticated_session(&req.extensions())?
        .user
        .id
        .to_string();

    // ----- Complete Account Deletion
    delete_user_callback_operation(
        &ctx,
        DeleteUserCallbackInput {
            user_id,
            token: query.token.clone(),
        },
    )
    .await?;

    // ----- Redirect or Return Success
    if let Some(callback_url) = &query.callback_url {
        let request_origin = request_origin(&ctx, &req)?;
        validate_callback_url(Some(callback_url), &request_origin)?;

        return Ok(HttpResponse::Found()
            .append_header((actix_web::http::header::LOCATION, callback_url.to_owned()))
            .cookie(build_removal_session_cookie())
            .finish());
    }

    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
        })))
}
