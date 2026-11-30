use actix_web::{HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::auth::{
    MetadataConfig,
    email::{
        SignInEmailInput, SignUpInput, sign_in_email as sign_in_email_operation,
        sign_up as sign_up_operation,
    },
};

use crate::{
    cookies::build_session_cookie,
    error::ServerError,
    utils::{request_metadata, request_origin},
};

// -------------------- Sign Up --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignUpRequest {
    /// Email address of the user.
    pub email: String,
    /// Password of the user.
    pub password: String,

    /// Name of the user.
    pub name: String,
    /// Profile image URL of the user.
    pub image: Option<String>,

    /// Whether the session should be remembered.
    ///
    /// Defaults to `false`.
    #[serde(default)]
    pub remember_me: bool,

    /// Application URL to redirect to after email verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(
    name = "auth.sign_up",
    skip_all,
    fields(
        remember_me = body.remember_me,
        auto_sign_in = ctx.config().authentication.email_and_password.auto_sign_in
    ),
    err
)]
pub async fn sign_up<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SignUpRequest>,
) -> Result<HttpResponse, ServerError> {
    validate_callback_url(body.callback_url.as_deref(), &ctx)?;

    let origin = request_origin(&ctx, &req)?;
    let (ip_address, user_agent) = request_metadata(&req);

    let result = sign_up_operation(
        &ctx,
        SignUpInput {
            name: body.name.clone(),
            email: body.email.clone(),
            password: body.password.clone(),
            image: body.image.clone(),
            remember_me: body.remember_me,
            callback_url: body.callback_url.clone(),
        },
        MetadataConfig {
            ip_address,
            user_agent,
        },
        &origin,
    )
    .await?;

    let mut response = HttpResponse::Ok();

    if let Some(session) = result.session.as_ref() {
        response.cookie(build_session_cookie(session));
    }

    Ok(response.json(json!({
        "token": result.token,
        "user": result.user,
    })))
}

// -------------------- Sign In --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInEmailRequest {
    /// Email address of the user.
    pub email: String,

    /// Password of the user.
    pub password: String,

    /// Whether the session should be remembered.
    ///
    /// Defaults to `true`.
    #[serde(default = "default_remember_me")]
    pub remember_me: bool,

    /// Application URL to redirect to after email verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

/// Returns the default value for `remember_me` during sign-in.
fn default_remember_me() -> bool {
    true
}

#[tracing::instrument(
    name = "auth.sign_in_email",
    skip_all,
    fields(remember_me = body.remember_me),
    err
)]
pub async fn sign_in_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SignInEmailRequest>,
) -> Result<HttpResponse, ServerError> {
    validate_callback_url(body.callback_url.as_deref(), &ctx)?;

    let origin = request_origin(&ctx, &req)?;
    let (ip_address, user_agent) = request_metadata(&req);

    let result = sign_in_email_operation(
        &ctx,
        SignInEmailInput {
            email: body.email.clone(),
            password: body.password.clone(),
            remember_me: body.remember_me,
            callback_url: body.callback_url.clone(),
        },
        MetadataConfig {
            ip_address,
            user_agent,
        },
        &origin,
    )
    .await?;

    Ok(HttpResponse::Ok()
        .cookie(build_session_cookie(&result.session))
        .json(json!({
            "token": result.token,
            "user": result.user,
        })))
}

// -------------------- Helpers --------------------

/// Validates an optional application callback URL.
///
/// Relative paths are allowed, but protocol-relative URLs are not.
fn validate_callback_url(
    callback_url: Option<&str>,
    ctx: &AuthrContext<impl AuthDatabase + 'static>,
) -> Result<(), ServerError> {
    let Some(callback_url) = callback_url else {
        return Ok(());
    };

    if callback_url.starts_with('/') && !callback_url.starts_with("//") {
        return Ok(());
    }

    if !ctx.config().base_url.is_allowed(callback_url) {
        return Err(ServerError::InvalidCallbackUrl);
    }

    Ok(())
}
