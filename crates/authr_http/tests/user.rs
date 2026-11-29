use actix_web::{
    App,
    http::{Method, StatusCode, header},
    test as actix_test, web,
};
use serde_json::{Value, json};

use authr_core::{config::AuthrConfig, context::AuthrContext};
use authr_database::redb::RedbDatabase;
use authr_http::{middleware::rate_limit::RateLimiter, router};
use authr_operations::auth::{
    MetadataConfig,
    email::{SignUpInput, sign_up},
};

mod common;
use common::{create_context, log::init_tracing};

// -------------------- Constants --------------------

const AUTH_BASE_PATH: &str = "/api/auth";
const SESSION_COOKIE: &str = "authr_session";
const REQUEST_ORIGIN: &str = "https://auth.example.com";
const PASSWORD: &str = "password123";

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
        password: PASSWORD.to_owned(),
        name: "Test User".to_owned(),
        image: None,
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

async fn create_context_with_deletion() -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new(
        "Authr Tests",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    );

    config.user.delete_user_enabled = true;

    common::create_context_with(common::create_database().await, config).await
}

// -------------------- Update User --------------------

#[actix_web::test]
async fn update_user_returns_updated_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Update User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["email"], "test@example.com");
    assert_eq!(body["user"]["emailVerified"], false);
    assert!(body["user"]["id"].is_string());
    assert!(body["user"]["image"].is_null());
}

#[actix_web::test]
async fn update_user_preserves_image_when_field_is_omitted() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Set Profile Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "image": "https://example.com/avatar.png",
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Update User Without Changing Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["image"], "https://example.com/avatar.png");
}

#[actix_web::test]
async fn update_user_clears_image_when_null_is_provided() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Set Profile Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "image": "https://example.com/avatar.png",
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Remove Profile Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "image": null,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert!(body["user"]["image"].is_null());
}

#[actix_web::test]
async fn update_user_rejects_unknown_request_fields() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Update User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
            "unexpected": true,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn update_user_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Update User
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Delete User --------------------

#[actix_web::test]
async fn delete_user_deletes_account_and_clears_cookie() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user_id, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, ctx) = init_app!(ctx);

    // ----- Delete User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": PASSWORD,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = actix_test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(
        body,
        json!({
            "success": true,
        })
    );

    let user = ctx.store().find_user_by_id(&user_id).await.unwrap();
    let sessions = ctx
        .store()
        .find_sessions_by_user_id(&user_id)
        .await
        .unwrap();

    assert!(user.is_none());
    assert!(sessions.is_empty());
}

#[actix_web::test]
async fn delete_user_rejects_unknown_request_fields() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Delete User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": PASSWORD,
            "unexpected": true,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn delete_user_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context_with_deletion().await);

    // ----- Delete User
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": PASSWORD,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
