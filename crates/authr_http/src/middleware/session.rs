use std::sync::Arc;

use chrono::Utc;
use uniroute::{
    Extensions, HttpRequest, HttpResponse, Next, Payload, UnirouteError,
    header::{HeaderValue, SET_COOKIE},
};

use authr_common::types::{Session, User};
use authr_core::{context::AuthrContext, database::AuthDatabase};

use crate::{
    cookies::{build_session_cookie, extract_session_token},
    error::ServerError,
};

/// Authentication data attached to requests with a valid session.
///
/// It intentionally does not implement `Debug` because it contains
/// the raw session token.
#[derive(Clone)]
pub struct AuthenticatedSession {
    /// The authenticated user's session.
    pub session: Session,
    /// The user associated with the session.
    pub user: User,
    /// The raw session token extracted from the request.
    pub token: String,
    /// Whether the session was recently authenticated.
    pub is_fresh: bool,
    /// Whether the session was refreshed during this request.
    pub refreshed: bool,
}

/// Requires a valid authenticated session to access the requested resource.
#[tracing::instrument(target = "middleware::session::require_session", skip_all, err)]
pub async fn require_session<D: AuthDatabase + 'static>(
    request: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    // ----- Retrieve Authentication Context
    let Some(context) = request.app_data::<Arc<AuthrContext<D>>>() else {
        tracing::error!("AuthrContext is missing from router application data");
        return Ok(HttpResponse::InternalServerError().finish());
    };

    // ----- Extract Session Token
    let Some(session_token) = extract_session_token(&request) else {
        tracing::debug!("Authentication required but no session token was provided");
        return Ok(unauthorized_response());
    };

    // ----- Resolve Authenticated Session
    let authenticated = match resolve_session(context, &session_token).await {
        Ok(Some(authenticated)) => authenticated,
        Ok(None) => {
            tracing::debug!("Authentication failed because the session is invalid");
            return Ok(unauthorized_response());
        }
        Err(error) => {
            tracing::error!(error = ?error, "Failed to resolve authenticated session");
            return Ok(HttpResponse::InternalServerError().finish());
        }
    };

    tracing::debug!(
        session_id = %authenticated.session.id,
        user_id = %authenticated.user.id,
        is_fresh = authenticated.is_fresh,
        refreshed = authenticated.refreshed,
        "Authenticated request"
    );

    // ----- Build Refreshed Session Cookie
    let refreshed_cookie = if authenticated.refreshed {
        let mut session = authenticated.session.clone();
        session.token = authenticated.token.clone();
        Some(build_session_cookie(&session).to_string())
    } else {
        None
    };

    // ----- Attach Session to Request
    request.extensions_mut().insert(authenticated);
    let mut response = next.call(request, payload).await?;

    // ----- Append Refreshed Session Cookie
    if let Some(cookie) = refreshed_cookie {
        match HeaderValue::try_from(cookie) {
            Ok(value) => {
                response.headers_mut().append(SET_COOKIE, value);
            }
            Err(error) => {
                tracing::error!(%error, "Failed to construct refreshed session cookie");
            }
        }
    }

    Ok(response)
}

/// Resolves a session token into its associated authenticated session.
///
/// Returns `Ok(None)` when the session is missing, expired, or its user
/// no longer exists. Expired and orphaned sessions are deleted from storage.
#[tracing::instrument(target = "middleware::session::resolve_session", skip_all, err)]
pub async fn resolve_session<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    session_token: &str,
) -> Result<Option<AuthenticatedSession>, ServerError> {
    let store = ctx.store();

    // ----- Find Session
    let Some(session) = store.find_session_by_token(session_token).await? else {
        return Ok(None);
    };

    // ----- Check Session Expiration
    if session.expires_at <= Utc::now() {
        store.delete_session_by_token(session_token).await?;

        tracing::debug!(
            session_id = %session.id,
            "Deleted expired session"
        );

        return Ok(None);
    }

    // ----- Refresh Session if Necessary
    let Some((session, refreshed)) = ctx.refresh_session(session).await? else {
        return Ok(None);
    };

    // ----- Check Session Freshness
    let is_fresh = ctx.is_session_fresh(&session);

    // ----- Retrieve Associated User
    let user_id = session.user_id.to_string();

    let Some(user) = store.find_user_by_id(&user_id).await? else {
        store.delete_session_by_token(session_token).await?;

        tracing::debug!(
            session_id = %session.id,
            user_id,
            "Deleted session belonging to a missing user"
        );

        return Ok(None);
    };

    // ----- Build Authenticated Session
    Ok(Some(AuthenticatedSession {
        session,
        user,
        token: session_token.to_owned(),
        is_fresh,
        refreshed,
    }))
}

// ----- Build Unauthorized Response
fn unauthorized_response() -> HttpResponse {
    HttpResponse::Unauthorized().json(serde_json::json!({"message": "Unauthorized"}))
}

// -------------------- Utilities  --------------------

/// Extracts the authenticated session from the request extensions.
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if no authenticated session is present.
pub fn get_authenticated_session(
    extensions: &Extensions,
) -> Result<&AuthenticatedSession, ServerError> {
    extensions
        .get::<AuthenticatedSession>()
        .ok_or(ServerError::Internal)
}
