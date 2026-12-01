use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::password::{
    ChangePasswordInput, SetPasswordInput, VerifyPasswordInput,
    change_password as change_password_operation, set_password as set_password_operation,
    verify_password as verify_password_operation,
};

use crate::{error::ServerError, middleware::session::get_authenticated_session};

// -------------------- Verify Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyPasswordRequest {
    /// Current password to verify.
    pub password: String,
}

#[tracing::instrument(name = "auth.verify_password", skip_all)]
/// Verifies the authenticated user's current password.
pub async fn verify_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<VerifyPasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };
    let body = body.into_inner();

    verify_password_operation(
        ctx.get_ref(),
        VerifyPasswordInput {
            user_id,
            password: body.password,
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Change Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangePasswordRequest {
    /// New password to set.
    pub new_password: String,

    /// Current password of the user.
    pub current_password: String,

    /// Whether to revoke all other sessions while preserving the current session.
    #[serde(default)]
    pub revoke_other_sessions: bool,
}

#[tracing::instrument(name = "auth.change_password", skip_all)]
/// Changes the authenticated user's existing password.
pub async fn change_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<ChangePasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let (user_id, session_id) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.session.id.to_string(),
        )
    };
    let body = body.into_inner();

    change_password_operation(
        ctx.get_ref(),
        ChangePasswordInput {
            user_id,
            current_password: body.current_password,
            new_password: body.new_password,
            revoke_other_sessions: body.revoke_other_sessions,
            current_session_id: session_id,
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Set Password --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPasswordRequest {
    /// New password to set.
    pub new_password: String,
}

#[tracing::instrument(name = "auth.set_password", skip_all)]
/// Sets a password for an authenticated user who doesn't already have one.
pub async fn set_password<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SetPasswordRequest>,
) -> Result<HttpResponse, ServerError> {
    let user_id = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        authenticated.user.id.to_string()
    };
    let body = body.into_inner();

    set_password_operation(
        ctx.get_ref(),
        SetPasswordInput {
            user_id,
            new_password: body.new_password,
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}
