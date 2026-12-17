use uniroute::{
    HttpRequest, HttpResponse, Next, Payload, UnirouteError,
    header::{HeaderValue, SET_COOKIE},
};

use authr_core::AuthrStore;

use crate::auth::{
    AuthPluginContext,
    cookies::{build_session_cookie, extract_session_token},
    database::operations::AuthDatabaseOperations,
    types::{Session, User},
    utils::resolve_session,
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
pub async fn require_session<P>(
    request: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    // ----- Retrieve Data
    let Some(store) = request.app_data::<AuthrStore<P>>() else {
        tracing::error!("AuthContext is missing from router application data");
        return Ok(HttpResponse::InternalServerError().finish());
    };

    let Some(plugin_ctx) = request.app_data::<AuthPluginContext>() else {
        tracing::error!("AuthPluginContext is missing from router application data");
        return Ok(HttpResponse::InternalServerError().finish());
    };

    // ----- Extract Session Token
    let Some(session_token) = extract_session_token(&request) else {
        tracing::debug!("Authentication required but no session token was provided");
        return Ok(unauthorized_response());
    };

    // ----- Resolve Authenticated Session
    let authenticated = match resolve_session(&store, &plugin_ctx.config, &session_token).await {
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

// ----- Build Unauthorized Response
fn unauthorized_response() -> HttpResponse {
    HttpResponse::Unauthorized().json(serde_json::json!({"message": "Unauthorized"}))
}
