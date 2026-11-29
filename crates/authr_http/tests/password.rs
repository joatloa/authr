use actix_web::{
    App,
    http::{StatusCode, header},
    test as actix_test, web,
};

use chrono::Duration;
use serde_json::{Value, json};

use authr_common::types::{Session, User};
use authr_database::redb::RedbDatabase;
use authr_http::{middleware::rate_limit::RateLimiter, router};

mod common;
use common::{create_context, log::init_tracing};

// -------------------- Helpers --------------------

macro_rules! init_app {
    ($context:expr) => {{
        let ctx = web::Data::new($context);
        let limiter = RateLimiter::new(
            ctx.config().rate_limit.clone(),
            ctx.config().base_path.clone(),
        );

        let app = actix_test::init_service(
            App::new()
                .app_data(ctx.clone())
                .app_data(web::Data::new(limiter))
                .service(web::scope("/api/auth").configure(router::config::<RedbDatabase>)),
        )
        .await;

        (app, ctx)
    }};
}

fn auth_request() -> actix_web::test::TestRequest {
    actix_test::TestRequest::default()
        .insert_header((header::HOST, "auth.example.com"))
        .insert_header((header::ORIGIN, "https://auth.example.com"))
}

async fn create_user_and_session(
    ctx: &authr_core::context::AuthrContext<RedbDatabase>,
) -> (User, Session) {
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

// -------------------- Verify Password --------------------

#[actix_web::test]
async fn verify_password_returns_success_for_authenticated_user() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // Sign up a new user
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/sign-up")
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    let token = body["token"].as_str().unwrap().to_owned();

    // ----- Send verify-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/verify-password")
        .insert_header((header::COOKIE, format!("authr_session={token}")))
        .set_json(json!({
            "password": "secure-password-123"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["status"], true);
}

#[actix_web::test]
async fn verify_password_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send verify-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/verify-password")
        .set_json(json!({
            "password": "secure-password-123"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn verify_password_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // Sign up a new user
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/sign-up")
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    let token = body["token"].as_str().unwrap().to_owned();

    // ----- Send verify-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/verify-password")
        .insert_header((header::COOKIE, format!("authr_session={token}")))
        .set_json(json!({
            "password": "secure-password-123",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Change Password --------------------

#[actix_web::test]
async fn change_password_returns_updated_user() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // Sign up a new user
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/sign-up")
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    let token = body["token"].as_str().unwrap().to_owned();

    // ----- Send change-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/change-password")
        .insert_header((header::COOKIE, format!("authr_session={token}")))
        .set_json(json!({
            "currentPassword": "secure-password-123",
            "newPassword": "new-secure-password-456"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;

    assert!(body["token"].is_null());
    assert_eq!(body["user"]["email"], "user@example.com");
}

#[actix_web::test]
async fn change_password_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send change-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/change-password")
        .set_json(json!({
            "currentPassword": "secure-password-123",
            "newPassword": "new-secure-password-456"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn change_password_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // Sign up a new user
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/sign-up")
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    let token = body["token"].as_str().unwrap().to_owned();

    // ----- Send change-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/change-password")
        .insert_header((header::COOKIE, format!("authr_session={token}")))
        .set_json(json!({
            "currentPassword": "secure-password-123",
            "newPassword": "new-secure-password-456",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Set Password --------------------

#[actix_web::test]
async fn set_password_returns_success_for_authenticated_user() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, session) = create_user_and_session(ctx.get_ref()).await;

    // ----- Send set-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/set-password")
        .insert_header((header::COOKIE, format!("authr_session={}", session.token)))
        .set_json(json!({
            "newPassword": "secure-password-123"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["status"], true);
}

#[actix_web::test]
async fn set_password_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send set-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/set-password")
        .set_json(json!({
            "newPassword": "secure-password-123"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn set_password_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, session) = create_user_and_session(ctx.get_ref()).await;

    // ----- Send set-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/set-password")
        .insert_header((header::COOKIE, format!("authr_session={}", session.token)))
        .set_json(json!({
            "newPassword": "secure-password-123",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Request Password Reset --------------------

#[actix_web::test]
async fn request_password_reset_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send password-reset request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/request-password-reset")
        .set_json(json!({
            "email": "unknown@example.com",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Reset Password Callback --------------------

#[actix_web::test]
async fn reset_password_callback_rejects_missing_callback_url() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send callback request without callbackURL
    let request = auth_request()
        .method(actix_web::http::Method::GET)
        .uri("/api/auth/reset-password/test-token")
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_callback_rejects_unknown_query_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send callback request with an unknown query field
    let request = auth_request()
        .method(actix_web::http::Method::GET)
        .uri("/api/auth/reset-password/test-token?callbackURL=%2Freset&unexpected=true")
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Reset Password --------------------

#[actix_web::test]
async fn reset_password_rejects_missing_token() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send reset-password request without a token
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/reset-password")
        .set_json(json!({
            "newPassword": "new-secure-password-456"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_rejects_missing_token_in_body_and_query() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send reset-password request with an empty query token
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/reset-password?token=")
        .set_json(json!({
            "newPassword": "new-secure-password-456"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_rejects_unknown_body_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send reset-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/reset-password")
        .set_json(json!({
            "newPassword": "new-secure-password-456",
            "token": "test-token",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_rejects_unknown_query_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send reset-password request
    let request = auth_request()
        .method(actix_web::http::Method::POST)
        .uri("/api/auth/reset-password?token=test-token&unexpected=true")
        .set_json(json!({
            "newPassword": "new-secure-password-456"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
