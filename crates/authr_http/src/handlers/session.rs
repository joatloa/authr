use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use serde::Deserialize;
use serde_json::json;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::session::{
    get_session as get_session_operation, list_sessions as list_sessions_operation,
    revoke_other_sessions as revoke_other_sessions_operation,
    revoke_session as revoke_session_operation, revoke_sessions as revoke_sessions_operation,
};

use crate::{
    cookies::{build_removal_session_cookie, extract_session_token},
    error::ServerError,
    middleware::session::get_authenticated_session,
};

// -------------------- Get Session --------------------

#[tracing::instrument(name = "auth.get_session", skip_all)]
pub async fn get_session<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
) -> Result<HttpResponse, ServerError> {
    // ----- Extract Session Token
    let Some(token) = extract_session_token(&req) else {
        return Ok(HttpResponse::Ok().json(json!(null)));
    };

    // ----- Resolve Session
    let result = get_session_operation(&ctx, &token).await?;

    // ----- Return Session
    match result {
        Some(result) => Ok(HttpResponse::Ok().json(json!({
            "session": {
                "id": result.session.id,
                "userId": result.session.user_id,
                "expiresAt": result.session.expires_at,
                "createdAt": result.session.created_at,
                "ipAddress": result.session.ip_address,
                "userAgent": result.session.user_agent,
            },
            "user": {
                "id": result.user.id,
                "name": result.user.name,
                "email": result.user.email,
                "emailVerified": result.user.email_verified,
                "image": result.user.image,
            },
        }))),
        None => Ok(HttpResponse::Ok()
            .cookie(build_removal_session_cookie())
            .json(json!(null))),
    }
}

// -------------------- List Sessions --------------------

#[tracing::instrument(name = "auth.list_sessions", skip_all)]
pub async fn list_sessions<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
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

    // ----- Retrieve Sessions
    let sessions = list_sessions_operation(&ctx, &user_id, &session_token).await?;

    Ok(HttpResponse::Ok().json(json!({
        "sessions": sessions.iter().map(|session| json!({
            "id": session.id,
            "userId": session.user_id,
            "expiresAt": session.expires_at,
            "createdAt": session.created_at,
            "ipAddress": session.ip_address,
            "userAgent": session.user_agent,
        })).collect::<Vec<_>>(),
    })))
}

// -------------------- Revoke Session --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeSessionRequest {
    /// Raw token of the session to revoke.
    pub token: String,
}

#[tracing::instrument(
    name = "auth.revoke_session",
    skip_all,
    fields(has_token = !body.token.is_empty())
)]
pub async fn revoke_session<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<RevokeSessionRequest>,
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

    // ----- Revoke Target Session
    let success = revoke_session_operation(&ctx, &user_id, &session_token, &body.token).await?;

    // ----- Build Response
    let mut response = HttpResponse::Ok();

    if success && body.token == session_token {
        return Ok(response.cookie(build_removal_session_cookie()).json(json!({
            "success": true,
        })));
    }

    Ok(response.json(json!({
        "success": success,
    })))
}

// -------------------- Revoke All Sessions --------------------

#[tracing::instrument(name = "auth.revoke_sessions", skip_all)]
pub async fn revoke_sessions<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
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

    // ----- Revoke Sessions
    revoke_sessions_operation(&ctx, &user_id, &session_token).await?;

    // ----- Clear Session Cookie
    Ok(HttpResponse::Ok()
        .cookie(build_removal_session_cookie())
        .json(json!({
            "success": true,
        })))
}

// -------------------- Revoke Other Sessions --------------------

#[tracing::instrument(name = "auth.revoke_other_sessions", skip_all)]
pub async fn revoke_other_sessions<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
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

    // ----- Revoke Other Sessions
    revoke_other_sessions_operation(&ctx, &user_id, &session_token).await?;

    // ----- Build Response
    Ok(HttpResponse::Ok().json(json!({
        "success": true,
    })))
}
