use std::sync::Arc;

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
    AUTH_BASE_PATH, AUTH_ORIGIN, TEST_EMAIL, create_context, create_context_with_email_change,
    create_context_with_verification, create_session_for_user_id, create_user, create_verification,
    integrations::{MockChangeEmailSender, MockEmailVerificationSender},
    log::init_tracing,
    post_auth_request, unauthenticated_post_request, unauthenticated_request,
};

// -------------------- Send Verification Email --------------------

#[tokio::test]
async fn send_verification_email_returns_success_and_sends_email() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    create_user(&ctx, TEST_EMAIL, false).await;

    let (app, _) = init_app!(ctx);

    // ----- Send verification email
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": "  TEST@EXAMPLE.COM  ",
            "callbackURL": "https://app.example.com/dashboard"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body, json!({ "status": true }));

    // ----- Verify email delivery
    let sent = sender
        .sent()
        .expect("verification email should have been sent");

    assert_eq!(sent.email, TEST_EMAIL);

    let url = url::Url::parse(&sent.url).unwrap();

    assert_eq!(url.origin().ascii_serialization(), AUTH_ORIGIN);
    assert_eq!(url.path(), "/api/auth/verify-email");

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(query.get("token"), Some(&sent.token));
    assert_eq!(
        query.get("callbackURL"),
        Some(&"https://app.example.com/dashboard".to_owned())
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
            "email": TEST_EMAIL,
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
            "email": TEST_EMAIL
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn send_verification_email_returns_success_authenticated_email_mismatch() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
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
    assert_eq!(response.status(), StatusCode::OK);
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_returns_success_for_already_verified_user() {
    // ----- Setup
    init_tracing();
    let sender = std::sync::Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), true).await;

    let user = create_user(&ctx, TEST_EMAIL, true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send verification email
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/send-verification-email"))
        .set_json(json!({
            "email": TEST_EMAIL
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(sender.sent().is_none());
}

// -------------------- Verify Email --------------------

#[tokio::test]
async fn verify_email_marks_user_as_verified_and_creates_session() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, true).await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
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
    assert_eq!(body["user"]["email"], TEST_EMAIL);
    assert_eq!(body["user"]["emailVerified"], true);
}

#[tokio::test]
async fn verify_email_does_not_create_session_when_auto_sign_in_is_disabled() {
    // ----- Setup
    init_tracing();
    let ctx = create_context_with_verification(None, false).await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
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

    let user = create_user(&ctx, TEST_EMAIL, false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(&ctx, user.id, &token, Utc::now() + Duration::minutes(10)).await;

    let (app, _) = init_app!(ctx);

    // ----- Verify email with callback
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={token}&callbackURL=https%3A%2F%2Fauth.example.com%2Fdashboard"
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
            "{AUTH_BASE_PATH}/verify-email?token={token}&callbackURL=https%3A%2F%2Fauth.example.com%2Fdashboard"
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

    let user = create_user(&ctx, TEST_EMAIL, false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(&ctx, user.id, &token, Utc::now() - Duration::minutes(1)).await;

    let (app, _) = init_app!(ctx);

    // ----- Verify expired token with callback
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/verify-email?token={token}&callbackURL=https%3A%2F%2Fauth.example.com%2Fdashboard"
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
            "{AUTH_BASE_PATH}/verify-email?token={}&callbackURL=https%3A%2F%2Fevil.example.com%2Fredirect",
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

// -------------------- Change Email --------------------

#[tokio::test]
async fn change_email_updates_unverified_user_immediately() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), true, true)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, ctx) = init_app!(ctx);

    // ----- Change email
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "  NEW@example.com  "
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["message"], "Email updated");
    assert_eq!(body["user"]["id"], user.id.to_string());
    assert_eq!(body["user"]["email"], "new@example.com");
    assert_eq!(body["user"]["emailVerified"], false);

    // ----- Verify email delivery
    let sent = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(sent.email, "new@example.com");
    assert!(change_sender.sent().is_none());

    // ----- Verify stored user
    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored_user.email, "new@example.com");
    assert!(!stored_user.email_verified);
}

#[tokio::test]
async fn change_email_sends_verification_to_new_address_for_unverified_user() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), true, false)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, ctx) = init_app!(ctx);

    // ----- Request email change
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "new@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["message"], "Verification email sent");

    // ----- Verify email delivery
    let sent = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(sent.email, "new@example.com");
    assert!(change_sender.sent().is_none());

    // ----- Verify email
    let request = unauthenticated_request().uri(&sent.url).to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    // Email-change verification must not automatically sign the user in.
    assert!(response.headers().get(header::SET_COOKIE).is_none());

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["user"]["id"], user.id.to_string());
    assert_eq!(body["user"]["email"], "new@example.com");
    assert_eq!(body["user"]["emailVerified"], false);

    // ----- Verify stored user
    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored_user.email, "new@example.com");
    assert!(!stored_user.email_verified);
}

#[tokio::test]
async fn change_email_removes_pending_verification_when_delivery_fails() {
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::failing());
    let ctx =
        create_context_with_email_change(email_sender, change_sender.clone(), false, false).await;
    let user = create_user(&ctx, TEST_EMAIL, true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;
    let (app, ctx) = init_app!(ctx);

    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({ "newEmail": "new@example.com" }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let sent = change_sender
        .sent()
        .expect("failed delivery should retain its token in the mock");
    assert!(
        ctx.store()
            .find_verification_by_identifier(&format!("email-verification:{}", sent.token))
            .await
            .unwrap()
            .is_none()
    );
    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, TEST_EMAIL);
}

#[tokio::test]
async fn change_email_confirms_current_address_then_verifies_new_address() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), true, false)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, ctx) = init_app!(ctx);

    // ----- Request email change
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "new@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["message"], "Verification email sent");

    // ----- Verify confirmation email
    let confirmation = change_sender
        .sent()
        .expect("confirmation email should be sent to the current address");

    assert_eq!(confirmation.user.email, TEST_EMAIL);
    assert_eq!(confirmation.new_email, "new@example.com");

    assert!(email_sender.sent().is_none());

    // ----- Confirm current email
    let request = unauthenticated_request()
        .uri(&confirmation.url)
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify confirmation response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(header::SET_COOKIE).is_none());

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["user"]["email"], TEST_EMAIL);
    assert_eq!(body["user"]["emailVerified"], true);

    // ----- Verify email delivery to new address
    let verification = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(verification.email, "new@example.com");

    // ----- Verify new email
    let request = unauthenticated_request()
        .uri(&verification.url)
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify final response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(header::SET_COOKIE).is_none());

    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["status"], true);
    assert_eq!(body["user"]["id"], user.id.to_string());
    assert_eq!(body["user"]["email"], "new@example.com");
    assert_eq!(body["user"]["emailVerified"], true);

    // ----- Verify stored user
    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(stored_user.email, "new@example.com");
    assert!(stored_user.email_verified);
}

#[tokio::test]
async fn change_email_rejects_unauthenticated_request() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), false, false)
            .await;

    let (app, _) = init_app!(ctx);

    // ----- Change email without a session
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "new@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());
}

#[tokio::test]
async fn change_email_rejects_invalid_email() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), false, false)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Change email to an invalid address
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "not-an-email"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());
}

#[tokio::test]
async fn change_email_rejects_unchanged_email() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), false, false)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Change email to the current address
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": " TEST@example.com "
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());
}

#[tokio::test]
async fn change_email_ignores_existing_email() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), false, false)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, true).await;
    create_user(&ctx, "existing@example.com", false).await;

    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Change email to an existing address
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "existing@example.com"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let body: Value = actix_test::read_body_json(response).await;

    // Do not reveal whether the requested address is already registered.
    assert_eq!(body, json!({ "status": true }));

    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());
}

#[tokio::test]
async fn change_email_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();

    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(email_sender.clone(), change_sender.clone(), false, false)
            .await;

    let user = create_user(&ctx, TEST_EMAIL, false).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/change-email"))
        .set_json(json!({
            "newEmail": "new@example.com",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());
}
