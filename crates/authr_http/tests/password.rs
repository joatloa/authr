use std::sync::Arc;

use actix_web::{
    http::{Method, StatusCode},
    test,
};
use serde_json::{Value, json};
use url::Url;

mod common;
use common::{
    AUTH_BASE_PATH, AUTH_ORIGIN, TEST_PASSWORD, create_context, create_context_with_password_reset,
    create_user_with_session, log::init_tracing, post_auth_request, unauthenticated_post_request,
    unauthenticated_request,
};

use crate::common::{
    TEST_EMAIL, create_user_with_password_and_session, integrations::MockPasswordResetSender,
};

// -------------------- Verify Password --------------------

#[actix_web::test]
async fn verify_password_returns_success_for_authenticated_user() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) =
        create_user_with_password_and_session(ctx.get_ref(), TEST_EMAIL, TEST_PASSWORD).await;

    // ----- Send Verify Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/verify-password"))
        .set_json(json!({
            "password": TEST_PASSWORD,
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
            "password": TEST_PASSWORD,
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
    let (_, token) = create_user_with_session(ctx.get_ref(), TEST_EMAIL).await;

    // ----- Send Verify Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/verify-password"))
        .set_json(json!({
            "password": TEST_PASSWORD,
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Change Password --------------------

#[actix_web::test]
async fn change_password_returns_success() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);
    let (_, token) =
        create_user_with_password_and_session(ctx.get_ref(), TEST_EMAIL, TEST_PASSWORD).await;

    // ----- Send Change Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/change-password"))
        .set_json(json!({
            "currentPassword": TEST_PASSWORD,
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = test::read_body_json(response).await;

    assert_eq!(body["status"], true);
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
            "currentPassword": TEST_PASSWORD,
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
    let (_, token) = create_user_with_session(ctx.get_ref(), TEST_EMAIL).await;

    // ----- Send Change Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/change-password"))
        .set_json(json!({
            "currentPassword": TEST_PASSWORD,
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
    let (_, token) = create_user_with_session(ctx.get_ref(), TEST_EMAIL).await;

    // ----- Send Set Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/set-password"))
        .set_json(json!({
            "newPassword": TEST_PASSWORD,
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
            "newPassword": TEST_PASSWORD,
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
    let (_, token) = create_user_with_session(ctx.get_ref(), TEST_EMAIL).await;

    // ----- Send Set Password Request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/set-password"))
        .set_json(json!({
            "newPassword": TEST_PASSWORD,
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

#[actix_web::test]
async fn request_and_reset_password_sends_link_consumes_token_and_revokes_sessions() {
    init_tracing();

    let sender = Arc::new(MockPasswordResetSender::new());
    let ctx = create_context_with_password_reset(sender.clone()).await;
    let (user_id, session_token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/request-password-reset"))
        .set_json(json!({
            "email": TEST_EMAIL,
            "redirectTo": "/reset-password",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["status"], true);

    let sent = sender
        .sent()
        .expect("password reset email should have been sent");
    let reset_url = Url::parse(&sent.url).unwrap();
    assert!(
        reset_url
            .path()
            .starts_with(&format!("{AUTH_BASE_PATH}/reset-password/"))
    );
    let query: std::collections::HashMap<_, _> = reset_url.query_pairs().into_owned().collect();
    assert_eq!(
        query.get("callbackURL").unwrap(),
        &(AUTH_ORIGIN.to_owned() + "/reset-password")
    );

    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/reset-password"))
        .set_json(json!({
            "token": sent.token.clone(),
            "newPassword": "new-secure-password-456",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body, json!({ "status": true }));

    let credential = ctx
        .store()
        .find_account_by_provider("credential", &user_id)
        .await
        .unwrap()
        .expect("credential account should remain");
    let password_hash = credential.password_hash.unwrap();
    assert!(
        ctx.verify_password("new-secure-password-456".to_owned(), password_hash.clone())
            .await
            .unwrap()
    );
    assert!(
        !ctx.verify_password(TEST_PASSWORD.to_owned(), password_hash)
            .await
            .unwrap()
    );
    assert!(
        ctx.store()
            .find_verification_by_identifier(&format!("reset-password:{}", sent.token))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        ctx.store()
            .find_session_by_token(&session_token)
            .await
            .unwrap()
            .is_none()
    );
}

#[actix_web::test]
async fn request_password_reset_removes_token_when_email_delivery_fails() {
    init_tracing();

    let sender = Arc::new(MockPasswordResetSender::failing());
    let ctx = create_context_with_password_reset(sender.clone()).await;
    let (user_id, _) = create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/request-password-reset"))
        .set_json(json!({ "email": TEST_EMAIL }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let sent = sender
        .sent()
        .expect("failed delivery should still expose the generated token to the mock");
    assert!(
        ctx.store()
            .find_verification_by_identifier(&format!("reset-password:{}", sent.token))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        ctx.store()
            .find_user_by_id(&user_id)
            .await
            .unwrap()
            .is_some()
    );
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
