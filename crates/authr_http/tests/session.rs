use actix_web::{
    App,
    http::{Method, StatusCode, header},
    test as actix_test, web,
};
use serde_json::{Value, json};

use authr_core::context::AuthrContext;
use authr_database::redb::RedbDatabase;
use authr_http::{middleware::rate_limit::RateLimiter, router};
use authr_operations::auth::{
    MetadataConfig,
    email::{SignInEmailInput, SignUpInput, sign_in_email, sign_up},
};

mod common;
use common::{create_context, log::init_tracing};

// -------------------- Constants --------------------

const AUTH_BASE_PATH: &str = "/api/auth";
const SESSION_COOKIE: &str = "authr_session";
const REQUEST_ORIGIN: &str = "https://auth.example.com";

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
                .service(web::scope(AUTH_BASE_PATH).configure(router::config::<RedbDatabase>)),
        )
        .await;

        (app, ctx)
    }};
}

fn auth_request(token: &str) -> actix_web::test::TestRequest {
    actix_test::TestRequest::default()
        .insert_header((header::HOST, "auth.example.com"))
        .insert_header((header::ORIGIN, REQUEST_ORIGIN))
        .insert_header((header::COOKIE, format!("{SESSION_COOKIE}={token}")))
}

fn unauthenticated_request() -> actix_web::test::TestRequest {
    actix_test::TestRequest::default()
        .insert_header((header::HOST, "auth.example.com"))
        .insert_header((header::ORIGIN, REQUEST_ORIGIN))
}

fn post_auth_request(token: &str) -> actix_web::test::TestRequest {
    auth_request(token).method(Method::POST)
}

fn unauthenticated_post_request() -> actix_web::test::TestRequest {
    unauthenticated_request().method(Method::POST)
}

fn metadata_config() -> MetadataConfig {
    MetadataConfig {
        ip_address: None,
        user_agent: None,
    }
}

fn sign_up_input(email: &str) -> SignUpInput {
    SignUpInput {
        email: email.to_owned(),
        password: "password123".to_owned(),
        name: "Test User".to_owned(),
        image: None,
        remember_me: false,
        callback_url: None,
    }
}

fn sign_in_input(email: &str) -> SignInEmailInput {
    SignInEmailInput {
        email: email.to_owned(),
        password: "password123".to_owned(),
        remember_me: false,
        callback_url: None,
    }
}

async fn create_user_with_session(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
) -> (String, String) {
    let result = sign_up(ctx, sign_up_input(email), metadata_config(), REQUEST_ORIGIN)
        .await
        .unwrap();

    (
        result.user.id.to_string(),
        result.token.expect("sign-up should create a session"),
    )
}

async fn create_additional_session(ctx: &AuthrContext<RedbDatabase>, email: &str) -> String {
    sign_in_email(ctx, sign_in_input(email), metadata_config(), REQUEST_ORIGIN)
        .await
        .unwrap()
        .token
}

// -------------------- Get Session --------------------

#[actix_web::test]
async fn get_session_returns_null_without_a_cookie() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Get Session
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/get-session"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), Value::Null);
}

#[actix_web::test]
async fn get_session_returns_session_and_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Get Session
    let request = auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/get-session"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user"]["email"], "test@example.com");
    assert_eq!(body["user"]["name"], "Test User");
    assert!(body["user"]["id"].is_string());

    assert!(body["session"]["id"].is_string());
    assert_eq!(body["session"]["userId"], body["user"]["id"]);
    assert!(body["session"]["createdAt"].is_string());
    assert!(body["session"]["expiresAt"].is_string());

    // Session tokens must never be exposed in the response.
    assert!(body.get("token").is_none());
    assert!(body["session"].get("token").is_none());
}

#[actix_web::test]
async fn get_session_returns_null_and_clears_cookie_for_unknown_token() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Get Session
    let request = auth_request("unknown-session-token")
        .uri(&format!("{AUTH_BASE_PATH}/get-session"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = actix_test::read_body(response).await;
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), Value::Null);
}

// -------------------- List Sessions --------------------

#[actix_web::test]
async fn list_sessions_returns_all_active_user_sessions() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let additional_token = create_additional_session(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- List Sessions
    let request = auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/list-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();
    let sessions = body["sessions"].as_array().unwrap();

    assert_eq!(sessions.len(), 2);

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap()
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap()
        .unwrap();

    assert!(sessions.iter().any(|session| {
        session["id"] == current_session.id.to_string() && session["userId"] == user_id
    }));

    assert!(sessions.iter().any(|session| {
        session["id"] == additional_session.id.to_string() && session["userId"] == user_id
    }));

    // Session tokens must not be exposed.
    for session in sessions {
        assert!(session.get("token").is_none());
    }
}

#[actix_web::test]
async fn list_sessions_does_not_return_another_users_sessions() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    create_user_with_session(&ctx, "other@example.com").await;

    let (app, _) = init_app!(ctx);

    // ----- List Sessions
    let request = auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/list-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);
}

#[actix_web::test]
async fn list_sessions_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- List Sessions
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/list-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Revoke Session --------------------

#[actix_web::test]
async fn revoke_session_deletes_owned_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let token_to_revoke = create_additional_session(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": token_to_revoke }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let session = ctx
        .store()
        .find_session_by_token(&token_to_revoke)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[actix_web::test]
async fn revoke_session_returns_false_for_unknown_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": "unknown-session-token" }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": false }));
}

#[actix_web::test]
async fn revoke_session_does_not_revoke_another_users_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (_, other_token) = create_user_with_session(&ctx, "other@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": other_token }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": false }));

    let session = ctx
        .store()
        .find_session_by_token(&other_token)
        .await
        .unwrap();

    assert!(session.is_some());
}

#[actix_web::test]
async fn revoke_session_clears_cookie_when_revoking_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Current Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": current_token }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[actix_web::test]
async fn revoke_session_rejects_unknown_request_fields() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({
            "token": "unknown-session-token",
            "unexpected": true,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn revoke_session_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Revoke Session
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": "some-session-token" }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Revoke All Sessions --------------------

#[actix_web::test]
async fn revoke_sessions_deletes_all_user_sessions_and_clears_cookie() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let additional_token = create_additional_session(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Sessions
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap();

    assert!(current_session.is_none());
    assert!(additional_session.is_none());
}

#[actix_web::test]
async fn revoke_sessions_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Revoke Sessions
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/revoke-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Revoke Other Sessions --------------------

#[actix_web::test]
async fn revoke_other_sessions_preserves_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let additional_token = create_additional_session(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Other Sessions
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-other-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap();

    assert!(current_session.is_some());
    assert!(additional_session.is_none());
}

#[actix_web::test]
async fn revoke_other_sessions_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Revoke Other Sessions
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/revoke-other-sessions"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
