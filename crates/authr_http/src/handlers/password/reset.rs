use actix_web::{HttpRequest, HttpResponse, http::header, web};
use serde::Deserialize;
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::password::{
    RequestPasswordResetInput, ResetPasswordInput, ValidatePasswordResetTokenInput,
    request_password_reset as request_password_reset_operation,
    reset_password as reset_password_operation,
    validate_password_reset_token as validate_password_reset_token_operation,
};

use crate::{error::ServerError, utils::request_origin};

// -------------------- Request Password Reset --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestPasswordReset {
    /// Email address of the user requesting a password reset.
    pub email: String,

    /// URL to redirect the user to after validating the reset token.
    pub redirect_to: Option<String>,
}

#[tracing::instrument(name = "auth.request_password_reset", skip_all)]
/// Creates a reset token and passes the reset link to the configured sender.
pub async fn request_password_reset<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<RequestPasswordReset>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();

    // ----- Request password reset
    request_password_reset_operation(
        ctx.get_ref(),
        RequestPasswordResetInput {
            email: body.email,
            redirect_to: body.redirect_to,
            request_origin: request_origin(&req)?,
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(json!({
        "status": true,
        "message": "If this email exists in our system, check your email for the reset link"
    })))
}

// -------------------- Reset Password Callback --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallbackQuery {
    /// Unvalidated frontend URL to redirect to after token validation.
    #[serde(rename = "callbackURL")]
    pub callback_url: String,
}

#[tracing::instrument(name = "auth.reset_password_callback", skip_all)]
/// Validates a reset token and redirects to the supplied callback URL.
pub async fn reset_password_callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    path: web::Path<String>,
    query: web::Query<CallbackQuery>,
) -> Result<HttpResponse, ServerError> {
    let verification_token = path.into_inner();
    let query = query.into_inner();

    // ----- Validate reset token and prepare redirect
    let result = validate_password_reset_token_operation(
        ctx.get_ref(),
        ValidatePasswordResetTokenInput {
            token: verification_token,
            callback_url: query.callback_url,
            request_origin: request_origin(&req)?,
        },
    )
    .await?;

    // ----- Redirect to callback
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, result.redirect_url.as_str()))
        .finish())
}

// -------------------- Reset Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordRequest {
    /// New password to set.
    pub new_password: String,

    /// Reset token, if supplied in the request body.
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResetPasswordQuery {
    /// Reset token, if supplied as a query parameter.
    pub token: Option<String>,
}

#[tracing::instrument(name = "auth.reset_password", skip_all)]
/// Replaces the password associated with a valid, unexpired reset token.
pub async fn reset_password<D: AuthDatabase + 'static>(
    ctx: web::Data<AuthrContext<D>>,
    query: Option<web::Query<ResetPasswordQuery>>,
    body: web::Json<ResetPasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();
    let query = query.map(|query| query.into_inner());

    // ----- Retrieve reset token
    let token = body
        .token
        .or_else(|| query.and_then(|query| query.token))
        .ok_or(ServerError::InvalidResetToken)?;

    // ----- Reset password
    reset_password_operation(
        ctx.get_ref(),
        ResetPasswordInput {
            token,
            new_password: body.new_password,
        },
    )
    .await?;

    tracing::info!("Password updated successfully");

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}
