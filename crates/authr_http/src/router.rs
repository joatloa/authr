use std::sync::Arc;

use uniroute::{Endpoint, HttpResponse, Method, Router, UnirouteError};

use authr_core::{context::AuthrContext, database::AuthDatabase};

use crate::{
    handlers,
    middleware::{self, rate_limit::RateLimiter},
};

macro_rules! endpoint {
    ($base:expr, $path:literal, $method:ident, $handler:expr) => {
        Endpoint::path(format!("{}{}", $base, $path))
            .method(Method::$method)
            .handler($handler)
    };
}

macro_rules! protected_endpoint {
    ($base:expr, $path:literal, $method:ident, $handler:expr) => {
        endpoint!($base, $path, $method, $handler)
            .middleware(middleware::session::require_session::<D>)
    };
}

/// Creates the backend-independent router containing Authr's HTTP API.
///
/// The returned router can be hosted by any server supported by Uniroute.
/// The configured base path is included in every registered endpoint.
pub fn create_router<D: AuthDatabase + 'static>(context: impl Into<Arc<AuthrContext<D>>>) -> Router
where
    AuthrContext<D>: 'static,
{
    let context = context.into();
    let (base_path, rate_limit_config) = {
        let config = context.config();
        (
            config.base_path.trim_end_matches('/').to_owned(),
            config.security.rate_limit.clone(),
        )
    };
    let rate_limiter = RateLimiter::new(rate_limit_config, &base_path);

    let mut router = Router::new()
        .app_data(context)
        .app_data(rate_limiter)
        .middleware(middleware::csrf::csrf_protection::<D>)
        .middleware(middleware::rate_limit::rate_limit)
        .middleware(middleware::origin::request_origin::<D>)
        .on_error(|error, _request| async move {
            match error {
                UnirouteError::Extractor(_) => {
                    HttpResponse::BadRequest().json(serde_json::json!({"error": "Invalid request"}))
                }
                error => {
                    tracing::error!(%error, "Uniroute request processing failed");
                    HttpResponse::InternalServerError().finish()
                }
            }
        });

    let endpoints = vec![
        // ---------- Email Flow
        endpoint!(base_path, "/sign-up", POST, handlers::sign_up::<D>),
        endpoint!(
            base_path,
            "/sign-in/email",
            POST,
            handlers::sign_in_email::<D>
        ),
        // ---------- Social Flow
        endpoint!(
            base_path,
            "/sign-in/social",
            POST,
            handlers::sign_in_social::<D>
        ),
        endpoint!(
            base_path,
            "/callback/{provider}",
            GET,
            handlers::callback::<D>
        ),
        // ---------- Sign Out
        endpoint!(base_path, "/sign-out", POST, handlers::sign_out::<D>),
        // ---------- Password
        endpoint!(
            base_path,
            "/request-password-reset",
            POST,
            handlers::request_password_reset::<D>
        ),
        endpoint!(
            base_path,
            "/reset-password/{token}",
            GET,
            handlers::reset_password_callback::<D>
        ),
        endpoint!(
            base_path,
            "/reset-password",
            POST,
            handlers::reset_password::<D>
        ),
        protected_endpoint!(
            base_path,
            "/verify-password",
            POST,
            handlers::verify_password::<D>
        ),
        protected_endpoint!(
            base_path,
            "/change-password",
            POST,
            handlers::change_password::<D>
        ),
        protected_endpoint!(
            base_path,
            "/set-password",
            POST,
            handlers::set_password::<D>
        ),
        // ---------- Email
        endpoint!(
            base_path,
            "/send-verification-email",
            POST,
            handlers::send_verification_email::<D>
        ),
        protected_endpoint!(
            base_path,
            "/change-email",
            POST,
            handlers::change_email::<D>
        ),
        endpoint!(base_path, "/verify-email", GET, handlers::verify_email::<D>),
        // ---------- Session
        endpoint!(base_path, "/get-session", GET, handlers::get_session::<D>),
        protected_endpoint!(
            base_path,
            "/list-sessions",
            GET,
            handlers::list_sessions::<D>
        ),
        protected_endpoint!(
            base_path,
            "/revoke-session",
            POST,
            handlers::revoke_session::<D>
        ),
        protected_endpoint!(
            base_path,
            "/revoke-sessions",
            POST,
            handlers::revoke_sessions::<D>
        ),
        protected_endpoint!(
            base_path,
            "/revoke-other-sessions",
            POST,
            handlers::revoke_other_sessions::<D>
        ),
        // ---------- User
        protected_endpoint!(base_path, "/update-user", POST, handlers::update_user::<D>),
        protected_endpoint!(base_path, "/delete-user", POST, handlers::delete_user::<D>),
        protected_endpoint!(
            base_path,
            "/delete-user/callback",
            GET,
            handlers::delete_user_callback::<D>
        ),
        // ---------- Account
        protected_endpoint!(
            base_path,
            "/list-accounts",
            GET,
            handlers::list_accounts::<D>
        ),
        protected_endpoint!(
            base_path,
            "/get-access-token",
            POST,
            handlers::get_access_token::<D>
        ),
        protected_endpoint!(
            base_path,
            "/refresh-token",
            POST,
            handlers::refresh_token::<D>
        ),
        protected_endpoint!(base_path, "/account-info", GET, handlers::account_info::<D>),
        protected_endpoint!(
            base_path,
            "/link-account",
            POST,
            handlers::link_social_account::<D>
        ),
        protected_endpoint!(
            base_path,
            "/unlink-account",
            POST,
            handlers::unlink_account::<D>
        ),
    ];

    router = router
        .endpoints(endpoints)
        .expect("Authr route definitions must be valid");

    router
}
