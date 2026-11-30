use std::time::{Duration as StdDuration, Instant};

use actix_web::{
    http::{StatusCode, header},
    test as actix_test,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use authr_http::cookies::SESSION_COOKIE_NAME;

mod common;
use crate::common::{
    AUTH_BASE_PATH, REQUEST_ORIGIN, create_context, create_context_with_verification,
    create_session_for_user_id, create_user, create_verification,
    integrations::MockEmailVerificationSender, log::init_tracing, post_auth_request,
    unauthenticated_post_request, unauthenticated_request,
};

// -------------------- Send Verification Email --------------------

#[tokio::test]
async fn send_verification_email_returns_success_and_sends_email() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    create_user(&ctx, "user@example.com", false).await;

    let (app, _) = init_app!(ctx);

    // ----- Send verification email
    let started = Instant::now();

    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "  USER@EXAMPLE.COM  ",
            "callbackUrl": "https://auth.example.com/dashboard"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body, json!({ "status": true }));

    // Unauthenticated requests should take at least the minimum response time.
    assert!(started.elapsed() >= StdDuration::from_millis(500));

    // ----- Verify email delivery
    let sent = sender
        .sent()
        .expect("verification email should have been sent");

    assert_eq!(sent.email, "user@example.com");

    let url = url::Url::parse(&sent.url).unwrap();

    assert_eq!(url.origin().ascii_serialization(), REQUEST_ORIGIN);
    assert_eq!(url.path(), "/verify-email");

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(query.get("token"), Some(&sent.token));
    assert_eq!(
        query.get("callbackURL"),
        Some(&"https://auth.example.com/dashboard".to_owned())
    );
}

#[tokio::test]
async fn send_verification_email_returns_success_for_unknown_email() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let (app, _) = init_app!(ctx);

    // ----- Send verification email
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "unknown@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body, json!({ "status": true }));

    // Unknown addresses must not reveal whether an account exists.
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "user@example.com",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_rejects_invalid_email() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let (app, _) = init_app!(ctx);

    // ----- Send invalid email
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "not-an-email"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_rejects_disabled_verification() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (app, _) = init_app!(ctx);

    // ----- Send verification email
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "user@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn send_verification_email_rejects_authenticated_email_mismatch() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send verification email for a different address
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "another@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_rejects_already_verified_user() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send verification email
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "user@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(sender.sent().is_none());
}

// -------------------- Verify Email --------------------

#[tokio::test]
async fn verify_email_marks_user_as_verified_and_creates_session() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, true).await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(&ctx, user.id, &token, Utc::now() + Duration::minutes(10)).await;

    let (app, _) = init_app!(ctx);

    // ----- Verify email
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/verify-email?token={token}"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let cookies: Vec<_> = response.headers().get_all(header::SET_COOKIE).collect();

    assert!(
        cookies.iter().any(|cookie| {
            cookie
                .to_str()
                .is_ok_and(|value| value.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        }),
        "successful verification should set a session cookie"
    );

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["user"]["id"], user.id.to_string());
    assert_eq!(body["user"]["email"], "user@example.com");
    assert_eq!(body["user"]["emailVerified"], true);
}

#[tokio::test]
async fn verify_email_does_not_create_session_when_auto_sign_in_is_disabled() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(&ctx, user.id, &token, Utc::now() + Duration::minutes(10)).await;

    let (app, _) = init_app!(ctx);

    // ----- Verify email
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/verify-email?token={token}"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(header::SET_COOKIE).is_none());

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["user"]["id"], user.id.to_string());
    assert_eq!(body["user"]["emailVerified"], true);
}

#[tokio::test]
async fn verify_email_redirects_to_callback_after_success() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(&ctx, user.id, &token, Utc::now() + Duration::minutes(10)).await;

    let (app, _) = init_app!(ctx);

    // ----- Verify email with callback
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={token}&callbackUrl=https%3A%2F%2Fauth.example.com%2Fdashboard"
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FOUND);

    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "https://auth.example.com/dashboard"
    );
}

#[tokio::test]
async fn verify_email_redirects_with_invalid_token_error() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;
    let (app, _) = init_app!(ctx);

    let token = Uuid::new_v4();

    // ----- Verify unknown token with callback
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={token}&callbackUrl=https%3A%2F%2Fauth.example.com%2Fdashboard"
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FOUND);

    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();

    let url = url::Url::parse(location).unwrap();

    assert_eq!(url.path(), "/dashboard");

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(
        query.get("error").map(String::as_str),
        Some("INVALID_TOKEN")
    );
}

#[tokio::test]
async fn verify_email_redirects_with_expired_token_error() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;

    let user = create_user(&ctx, "user@example.com", false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(&ctx, user.id, &token, Utc::now() - Duration::minutes(1)).await;

    let (app, _) = init_app!(ctx);

    // ----- Verify expired token with callback
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={token}&callbackUrl=https%3A%2F%2Fauth.example.com%2Fdashboard"
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FOUND);

    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();

    let url = url::Url::parse(location).unwrap();

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(
        query.get("error").map(String::as_str),
        Some("TOKEN_EXPIRED")
    );
}

#[tokio::test]
async fn verify_email_rejects_invalid_callback_url() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;
    let (app, _) = init_app!(ctx);

    // ----- Send verification request with an external callback
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={}&callbackUrl=https%3A%2F%2Fevil.example.com%2Fredirect",
            Uuid::new_v4()
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn verify_email_rejects_unknown_query_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;
    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown query field
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={}&unexpected=true",
            Uuid::new_v4()
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn verify_email_rejects_disabled_verification() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (app, _) = init_app!(ctx);

    // ----- Verify email
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={}",
            Uuid::new_v4()
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
