use actix_web::{
    http::{Method, StatusCode},
    test,
};
use serde_json::{Value, json};

mod common;
use common::{
    AUTH_BASE_PATH, PASSWORD, create_context, create_user_with_session, log::init_tracing,
    post_auth_request, unauthenticated_post_request, unauthenticated_request,
};

use crate::common::create_user_with_password_and_session;

// -------------------- Verify Password --------------------

#[actix_web::test]
async fn verify_password_returns_success_for_authenticated_user() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) =
        create_user_with_password_and_session(ctx.get_ref(), "user@example.com", PASSWORD).await;

    // ----- Send Verify Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/verify-password"))
        .set_json(json!({
            "password": PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["status"], true);
}

#[actix_web::test]
async fn verify_password_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Verify Password Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/verify-password"))
        .set_json(json!({
            "password": PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn verify_password_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send Verify Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/verify-password"))
        .set_json(json!({
            "password": PASSWORD,
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Change Password --------------------

#[actix_web::test]
async fn change_password_returns_updated_user() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) =
        create_user_with_password_and_session(ctx.get_ref(), "user@example.com", PASSWORD).await;

    // ----- Send Change Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/change-password"))
        .set_json(json!({
            "currentPassword": PASSWORD,
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = test::read_body_json(response).await;

    assert!(body["token"].is_null());
    assert_eq!(body["user"]["email"], "user@example.com");
}

#[actix_web::test]
async fn change_password_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Change Password Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/change-password"))
        .set_json(json!({
            "currentPassword": PASSWORD,
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn change_password_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send Change Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/change-password"))
        .set_json(json!({
            "currentPassword": PASSWORD,
            "newPassword": "new-secure-password-456",
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Set Password --------------------

#[actix_web::test]
async fn set_password_returns_success_for_authenticated_user() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send Set Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/set-password"))
        .set_json(json!({
            "newPassword": PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["status"], true);
}

#[actix_web::test]
async fn set_password_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Set Password Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/set-password"))
        .set_json(json!({
            "newPassword": PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn set_password_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send Set Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/set-password"))
        .set_json(json!({
            "newPassword": PASSWORD,
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Request Password Reset --------------------

#[actix_web::test]
async fn request_password_reset_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Password Reset Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/request-password-reset"))
        .set_json(json!({
            "email": "unknown@example.com",
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Reset Password Callback --------------------

#[actix_web::test]
async fn reset_password_callback_rejects_missing_callback_url() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Callback Request
    let request = unauthenticated_request()
        .method(Method::GET)
        .uri(&format!("{AUTH_BASE_PATH}/reset-password/test-token"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_callback_rejects_unknown_query_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Callback Request
    let request = unauthenticated_request()
        .method(Method::GET)
        .uri(&format!(
            "{AUTH_BASE_PATH}/reset-password/test-token?callbackURL=%2Freset&unexpected=true"
        ))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Reset Password --------------------

#[actix_web::test]
async fn reset_password_rejects_missing_token() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Reset Password Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/reset-password"))
        .set_json(json!({
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_rejects_missing_token_in_body_and_query() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Reset Password Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/reset-password?token="))
        .set_json(json!({
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_rejects_unknown_body_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Reset Password Request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/reset-password"))
        .set_json(json!({
            "newPassword": "new-secure-password-456",
            "token": "test-token",
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn reset_password_rejects_unknown_query_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send Reset Password Request
    let request = unauthenticated_post_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/reset-password?token=test-token&unexpected=true"
        ))
        .set_json(json!({
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
