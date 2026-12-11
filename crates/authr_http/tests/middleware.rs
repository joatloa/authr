use std::{collections::HashMap, net::IpAddr};

use actix_web::{
    App,
    body::to_bytes,
    http::{Method, StatusCode, header},
    test as actix_test, web,
};
use chrono::Duration;

use authr_common::types::{Session, User};
use authr_core::{
    config::{RateLimitConfig, RateLimitRule},
    context::AuthrContext,
};
use authr_database::redb::RedbDatabase;
use authr_http::middleware::{
    csrf::{csrf_protection, validate_request_origin},
    rate_limit::{RateLimiter, rate_limit},
    session::{AuthenticatedSession, require_session, resolve_session},
};
use uniroute::{Endpoint, Router};
use uniroute::{
    HttpRequest, HttpResponse,
    header::{
        HeaderMap as UnirouteHeaderMap, HeaderName as UnirouteHeaderName,
        HeaderValue as UnirouteHeaderValue,
    },
};

mod common;
use crate::common::{create_context, log::init_tracing};

// -------------------- Helpers --------------------

async fn create_user_and_session(ctx: &AuthrContext<RedbDatabase>) -> (User, Session) {
    let user = User::new(
        "Test User".to_owned(),
        "user@example.com".to_owned(),
        true,
        None,
    );

    ctx.store().create_user(user.clone()).await.unwrap();

    let session = Session::new(user.id, None, None);
    let session = ctx
        .store()
        .create_session(session, Duration::days(1))
        .await
        .unwrap();

    (user, session)
}

fn rate_limit_config(max: u32, window: Duration) -> RateLimitConfig {
    RateLimitConfig {
        enabled: true,
        window,
        max,
        custom_rules: HashMap::new(),
    }
}

fn trusted_origin_request() -> actix_web::dev::ServiceRequest {
    actix_test::TestRequest::default()
        .insert_header((header::ORIGIN, "https://auth.example.com"))
        .to_srv_request()
}

fn uniroute_headers(headers: &actix_web::http::header::HeaderMap) -> UnirouteHeaderMap {
    let mut converted = UnirouteHeaderMap::new();

    for (name, value) in headers {
        let name = UnirouteHeaderName::from_bytes(name.as_str().as_bytes()).unwrap();
        let value = UnirouteHeaderValue::from_bytes(value.as_bytes()).unwrap();
        converted.append(name, value);
    }

    converted
}

macro_rules! csrf_app {
    ($method:ident $(, $context:expr)?) => {{
        let router = Router::new()
            $(.app_data(std::sync::Arc::new($context)))?
            .middleware(csrf_protection::<RedbDatabase>)
            .endpoint(
                Endpoint::path("/")
                    .method(uniroute::Method::$method)
                    .handler(|| async { "ok".to_owned() }),
            )
            .unwrap();

        let router = web::Data::new(router);
        actix_test::init_service(
            App::new()
                .app_data(router)
                .default_service(web::route().to(uniroute::adapters::actix_adapter::handler)),
        )
        .await
    }};
}

macro_rules! session_app {
    ($handler:expr $(, $context:expr)?) => {{
        let endpoint = Endpoint::path("/")
            .method(uniroute::Method::GET)
            .middleware(require_session::<RedbDatabase>)
            .handler($handler);
        let router = Router::new()
            $(.app_data(std::sync::Arc::new($context)))?
            .endpoint(endpoint)
            .unwrap();
        let router = web::Data::new(router);

        actix_test::init_service(
            App::new()
                .app_data(router)
                .default_service(web::route().to(uniroute::adapters::actix_adapter::handler)),
        )
        .await
    }};
}

// -------------------- Origin middleware --------------------

#[actix_test]
async fn origin_accepts_trusted_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = trusted_origin_request();

    // ----- Validate origin
    assert!(validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_rejects_untrusted_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .insert_header((header::ORIGIN, "https://evil.example.com"))
        .to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_rejects_null_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .insert_header((header::ORIGIN, "null"))
        .to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_rejects_malformed_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .insert_header((header::ORIGIN, "not a valid origin"))
        .to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_accepts_trusted_referer_when_origin_is_missing() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .insert_header((header::REFERER, "https://auth.example.com/account/settings"))
        .to_srv_request();

    // ----- Validate origin
    assert!(validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_rejects_untrusted_referer() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .insert_header((header::REFERER, "https://evil.example.com/account"))
        .to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_does_not_fall_back_to_referer_when_origin_is_untrusted() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .insert_header((header::ORIGIN, "https://evil.example.com"))
        .insert_header((header::REFERER, "https://auth.example.com/account"))
        .to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_rejects_duplicate_origin_headers() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default()
        .append_header((header::ORIGIN, "https://auth.example.com"))
        .append_header((header::ORIGIN, "https://auth.example.com"))
        .to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

#[actix_test]
async fn origin_rejects_missing_referer_when_origin_is_missing() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let req = actix_test::TestRequest::default().to_srv_request();

    // ----- Validate origin
    assert!(!validate_request_origin(
        &uniroute_headers(req.headers()),
        &ctx
    ));
}

// -------------------- CSRF middleware --------------------

#[actix_test]
async fn csrf_allows_safe_methods_without_origin() {
    init_tracing();

    // ----- Setup
    let app = csrf_app!(GET);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .method(Method::GET)
        .uri("/")
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
}

#[actix_test]
async fn csrf_allows_unsafe_request_without_browser_metadata() {
    init_tracing();

    // ----- Setup
    let app = csrf_app!(POST);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .method(Method::POST)
        .uri("/")
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
}

#[actix_test]
async fn csrf_allows_unsafe_request_with_trusted_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let app = csrf_app!(POST, ctx);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .method(Method::POST)
        .uri("/")
        .insert_header((header::ORIGIN, "https://auth.example.com"))
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
}

#[actix_test]
async fn csrf_rejects_unsafe_request_with_untrusted_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let app = csrf_app!(POST, ctx);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .method(Method::POST)
        .uri("/")
        .insert_header((header::ORIGIN, "https://evil.example.com"))
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let body = to_bytes(response.into_body()).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["message"], "Invalid request origin");
}

#[actix_test]
async fn csrf_rejects_cross_site_navigation() {
    // ----- Setup
    init_tracing();
    let app = csrf_app!(POST);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .method(Method::POST)
        .uri("/")
        .insert_header(("sec-fetch-site", "cross-site"))
        .insert_header(("sec-fetch-mode", "navigate"))
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[actix_test]
async fn csrf_requires_context_when_origin_validation_is_needed() {
    // ----- Setup
    init_tracing();
    let app = csrf_app!(POST);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .method(Method::POST)
        .uri("/")
        .insert_header((header::ORIGIN, "https://auth.example.com"))
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

// -------------------- Session middleware --------------------

#[actix_test]
async fn resolve_session_returns_none_for_unknown_token() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;

    // ----- Resolve session
    let result = resolve_session(&ctx, "unknown-session-token")
        .await
        .unwrap();

    // ----- Verify result
    assert!(result.is_none());
}

#[actix_test]
async fn resolve_session_returns_authenticated_session() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (user, session) = create_user_and_session(&ctx).await;

    // ----- Resolve session
    let result = resolve_session(&ctx, &session.token).await.unwrap();

    // ----- Verify result
    let authenticated = result.unwrap();

    assert_eq!(authenticated.user.id, user.id);
    assert_eq!(authenticated.session.id, session.id);
    assert_eq!(authenticated.token, session.token);
    assert!(authenticated.is_fresh);
    assert!(!authenticated.refreshed);
}

#[actix_test]
async fn require_session_rejects_missing_cookie() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;

    let app = session_app!(|| async { "ok".to_owned() }, ctx);

    // ----- Send request
    let req = actix_test::TestRequest::default().uri("/").to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_test]
async fn require_session_rejects_unknown_cookie() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;

    let app = session_app!(|| async { "ok".to_owned() }, ctx);

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .uri("/")
        .insert_header((header::COOKIE, "authr_session=unknown-session-token"))
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_test]
async fn require_session_attaches_authenticated_session() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (user, session) = create_user_and_session(&ctx).await;

    let app = session_app!(
        |req: HttpRequest| async move {
            let authenticated = req
                .extensions()
                .get::<AuthenticatedSession>()
                .cloned()
                .unwrap();

            HttpResponse::Ok().json(serde_json::json!({
                "user_id": authenticated.user.id,
                "session_id": authenticated.session.id,
                "is_fresh": authenticated.is_fresh,
            }))
        },
        ctx
    );

    // ----- Send request
    let req = actix_test::TestRequest::default()
        .uri("/")
        .insert_header((header::COOKIE, format!("authr_session={}", session.token)))
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body()).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user_id"], user.id.to_string());
    assert_eq!(body["session_id"], session.id.to_string());
    assert_eq!(body["is_fresh"], true);
}

#[actix_test]
async fn require_session_returns_internal_server_error_without_context() {
    // ----- Setup
    init_tracing();
    let app = session_app!(|| async { "ok".to_owned() });

    // ----- Send request
    let req = actix_test::TestRequest::default().uri("/").to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

// -------------------- Rate-limit middleware --------------------

#[test]
fn rate_limiter_allows_requests_up_to_limit() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(2, Duration::seconds(30)), "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..2 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/custom")
                .unwrap()
                .is_none()
        );
    }

    // ----- Verify limit
    assert!(
        limiter
            .check(Some(ip), "/api/auth/custom")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_uses_separate_buckets_for_different_ips() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(1, Duration::seconds(30)), "/api/auth");
    let first_ip: IpAddr = "192.0.2.1".parse().unwrap();
    let second_ip: IpAddr = "192.0.2.2".parse().unwrap();

    // ----- Check requests
    assert!(
        limiter
            .check(Some(first_ip), "/api/auth/custom")
            .unwrap()
            .is_none()
    );
    assert!(
        limiter
            .check(Some(first_ip), "/api/auth/custom")
            .unwrap()
            .is_some()
    );
    assert!(
        limiter
            .check(Some(second_ip), "/api/auth/custom")
            .unwrap()
            .is_none()
    );
}

#[test]
fn rate_limiter_normalizes_base_path() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(1, Duration::seconds(30)), "/api/auth/");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    assert!(
        limiter
            .check(Some(ip), "/api/auth/custom")
            .unwrap()
            .is_none()
    );

    // ----- Verify normalized bucket
    assert!(limiter.check(Some(ip), "/custom").unwrap().is_some());
}

#[test]
fn rate_limiter_ignores_query_parameters() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(1, Duration::seconds(30)), "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    assert!(
        limiter
            .check(Some(ip), "/api/auth/custom?first=1")
            .unwrap()
            .is_none()
    );

    // ----- Verify same bucket
    assert!(
        limiter
            .check(Some(ip), "/api/auth/custom?second=2")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_applies_sign_in_specific_limit() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(100, Duration::seconds(30)), "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..3 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/sign-in/email")
                .unwrap()
                .is_none()
        );
    }

    // ----- Verify endpoint-specific limit
    assert!(
        limiter
            .check(Some(ip), "/api/auth/sign-in/email")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_does_not_match_partial_endpoint_names() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(100, Duration::seconds(30)), "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..4 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/sign-in-extra")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn rate_limiter_applies_custom_exact_path_rule() {
    // ----- Setup
    init_tracing();
    let mut config = rate_limit_config(100, Duration::seconds(30));

    config.custom_rules.insert(
        "/sign-in/email".to_owned(),
        RateLimitRule {
            window: Duration::seconds(30),
            max: 2,
        },
    );

    let limiter = RateLimiter::new(config, "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..2 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/sign-in/email")
                .unwrap()
                .is_none()
        );
    }

    // ----- Verify custom limit
    assert!(
        limiter
            .check(Some(ip), "/api/auth/sign-in/email")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_applies_custom_parent_path_rule_to_subpaths() {
    // ----- Setup
    init_tracing();
    let mut config = rate_limit_config(100, Duration::seconds(30));

    config.custom_rules.insert(
        "/sign-in".to_owned(),
        RateLimitRule {
            window: Duration::seconds(30),
            max: 2,
        },
    );

    let limiter = RateLimiter::new(config, "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..2 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/sign-in/social")
                .unwrap()
                .is_none()
        );
    }

    // ----- Verify inherited limit
    assert!(
        limiter
            .check(Some(ip), "/api/auth/sign-in/social")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_custom_rule_overrides_builtin_rule() {
    // ----- Setup
    init_tracing();
    let mut config = rate_limit_config(100, Duration::seconds(30));

    config.custom_rules.insert(
        "/sign-in/email".to_owned(),
        RateLimitRule {
            window: Duration::seconds(30),
            max: 5,
        },
    );

    let limiter = RateLimiter::new(config, "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..5 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/sign-in/email")
                .unwrap()
                .is_none()
        );
    }

    // ----- Verify custom limit takes precedence
    assert!(
        limiter
            .check(Some(ip), "/api/auth/sign-in/email")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_prefers_most_specific_custom_rule() {
    // ----- Setup
    init_tracing();
    let mut config = rate_limit_config(100, Duration::seconds(30));

    config.custom_rules.insert(
        "/sign-in".to_owned(),
        RateLimitRule {
            window: Duration::seconds(30),
            max: 1,
        },
    );

    config.custom_rules.insert(
        "/sign-in/email".to_owned(),
        RateLimitRule {
            window: Duration::seconds(30),
            max: 3,
        },
    );

    let limiter = RateLimiter::new(config, "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check requests
    for _ in 0..3 {
        assert!(
            limiter
                .check(Some(ip), "/api/auth/sign-in/email")
                .unwrap()
                .is_none()
        );
    }

    // ----- Verify most specific rule
    assert!(
        limiter
            .check(Some(ip), "/api/auth/sign-in/email")
            .unwrap()
            .is_some()
    );
}

#[test]
fn rate_limiter_uses_shared_bucket_when_ip_is_unavailable() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(1, Duration::seconds(30)), "/api/auth");

    // ----- Check requests
    assert!(limiter.check(None, "/api/auth/custom").unwrap().is_none());

    // ----- Verify shared fallback bucket
    assert!(limiter.check(None, "/api/auth/custom").unwrap().is_some());
}

#[test]
fn rate_limiter_rejects_invalid_window() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(1, Duration::seconds(0)), "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check request
    let result = limiter.check(Some(ip), "/api/auth/custom");

    // ----- Verify error
    assert!(result.is_err());
}

#[test]
fn rate_limiter_rejects_zero_maximum() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(0, Duration::seconds(30)), "/api/auth");
    let ip: IpAddr = "192.0.2.1".parse().unwrap();

    // ----- Check request
    let result = limiter.check(Some(ip), "/api/auth/custom");

    // ----- Verify error
    assert!(result.is_err());
}

#[actix_test]
async fn rate_limit_middleware_rejects_excess_requests() {
    // ----- Setup
    init_tracing();
    let limiter = RateLimiter::new(rate_limit_config(1, Duration::seconds(30)), "/");

    let router = Router::new()
        .app_data(limiter)
        .middleware(rate_limit)
        .endpoint(
            Endpoint::path("/")
                .method(uniroute::Method::GET)
                .handler(|| async { "ok".to_owned() }),
        )
        .unwrap();
    let router = web::Data::new(router);
    let app = actix_test::init_service(
        App::new()
            .app_data(router)
            .default_service(web::route().to(uniroute::adapters::actix_adapter::handler)),
    )
    .await;

    // ----- Send first request
    let req = actix_test::TestRequest::default()
        .uri("/")
        .peer_addr("192.0.2.1:1234".parse().unwrap())
        .to_request();

    let first_response = actix_test::call_service(&app, req).await;

    // ----- Verify first response
    assert_eq!(first_response.status(), StatusCode::OK);

    // ----- Send second request
    let req = actix_test::TestRequest::default()
        .uri("/")
        .peer_addr("192.0.2.1:1234".parse().unwrap())
        .to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify rate-limit response
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
}

#[actix_test]
async fn rate_limit_middleware_returns_internal_server_error_without_limiter() {
    // ----- Setup
    init_tracing();
    let router = Router::new()
        .middleware(rate_limit)
        .endpoint(
            Endpoint::path("/")
                .method(uniroute::Method::GET)
                .handler(|| async { "ok".to_owned() }),
        )
        .unwrap();
    let router = web::Data::new(router);
    let app = actix_test::init_service(
        App::new()
            .app_data(router)
            .default_service(web::route().to(uniroute::adapters::actix_adapter::handler)),
    )
    .await;

    // ----- Send request
    let req = actix_test::TestRequest::default().uri("/").to_request();

    let response = actix_test::call_service(&app, req).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
