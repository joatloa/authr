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
    /// Unvalidated application URL to redirect to after email verification.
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
    let body = body.into_inner();

    // ----- Register user
    let (ip_address, user_agent) = request_metadata(&req);

    let result = sign_up_operation(
        ctx.get_ref(),
        SignUpInput {
            name: body.name,
            email: body.email,
            password: body.password,
            image: body.image,
            remember_me: body.remember_me,
            request_origin: request_origin(&req)?,
            callback_url: body.callback_url,
        },
        MetadataConfig {
            ip_address,
            user_agent,
        },
    )
    .await?;

    // ----- Build response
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
    /// Unvalidated application URL to redirect to after signing in.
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
    let body = body.into_inner();

    // ----- Authenticate user
    let (ip_address, user_agent) = request_metadata(&req);

    let result = sign_in_email_operation(
        ctx.get_ref(),
        SignInEmailInput {
            email: body.email,
            password: body.password,
            remember_me: body.remember_me,
            request_origin: request_origin(&req)?,
            callback_url: body.callback_url,
        },
        MetadataConfig {
            ip_address,
            user_agent,
        },
    )
    .await?;

    // ----- Build response
    Ok(HttpResponse::Ok()
        .cookie(build_session_cookie(&result.session))
        .json(json!({
            "token": result.token,
            "user": result.user,
        })))
}
