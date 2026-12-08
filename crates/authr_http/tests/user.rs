use std::sync::Arc;

use actix_web::{
    http::{StatusCode, header},
    test,
};
use chrono::Duration;
use serde_json::{Value, json};

mod common;
use crate::common::{
    AUTH_BASE_PATH, AUTH_ORIGIN, TEST_EMAIL, TEST_PASSWORD, auth_request, create_context,
    create_context_with_deletion, create_context_with_deletion_and_session_fresh_age,
    create_context_with_deletion_sender, create_user_with_password_and_session,
    create_user_with_session, integrations::MockDeleteAccountVerificationSender, log::init_tracing,
    post_auth_request, unauthenticated_post_request, unauthenticated_request,
};

// -------------------- Update User --------------------

#[actix_web::test]
async fn update_user_returns_updated_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, TEST_EMAIL).await;
    let (app, _) = init_app!(ctx);

    // ----- Update User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["email"], TEST_EMAIL);
    assert_eq!(body["user"]["emailVerified"], false);
    assert!(body["user"]["id"].is_string());
    assert!(body["user"]["image"].is_null());
}

#[actix_web::test]
async fn update_user_preserves_image_when_field_is_omitted() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, TEST_EMAIL).await;
    let (app, _) = init_app!(ctx);

    // ----- Set Profile Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "image": "https://example.com/avatar.png",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Update User Without Changing Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["image"], "https://example.com/avatar.png");
}

#[actix_web::test]
async fn update_user_clears_image_when_null_is_provided() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, TEST_EMAIL).await;
    let (app, _) = init_app!(ctx);

    // ----- Set Profile Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "image": "https://example.com/avatar.png",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Remove Profile Image
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "image": null,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert!(body["user"]["image"].is_null());
}

#[actix_web::test]
async fn update_user_rejects_unknown_request_fields() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, TEST_EMAIL).await;
    let (app, _) = init_app!(ctx);

    // ----- Update User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/update-user"))
        .set_json(json!({
            "name": "Updated User",
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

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

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Delete User --------------------

#[actix_web::test]
async fn delete_user_deletes_account_and_clears_cookie() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (user_id, token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    // ----- Delete User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": TEST_PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    // ----- Verify Deletion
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
async fn delete_user_allows_fresh_session_without_password() {
    init_tracing();

    let ctx = create_context_with_deletion().await;
    let (user_id, token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({}))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body, json!({ "success": true }));
    assert!(
        ctx.store()
            .find_user_by_id(&user_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[actix_web::test]
async fn delete_user_rejects_stale_session_without_password() {
    init_tracing();

    let ctx = create_context_with_deletion_and_session_fresh_age(Duration::milliseconds(1)).await;
    let (_, token) = create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, _) = init_app!(ctx);

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({}))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn delete_user_sends_verification_email_without_deleting_account() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user_id, token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    // ----- Request Deletion
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": TEST_PASSWORD,
            "callbackURL": "/account-deleted",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(header::SET_COOKIE));

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(
        body,
        json!({
            "success": true,
            "message": "Verification email sent",
        })
    );

    // ----- Verify Account Still Exists
    let user = ctx.store().find_user_by_id(&user_id).await.unwrap();
    let sessions = ctx
        .store()
        .find_sessions_by_user_id(&user_id)
        .await
        .unwrap();

    assert!(user.is_some());
    assert_eq!(sessions.len(), 1);
    assert!(!sender.sent().is_none());
}

#[actix_web::test]
async fn delete_user_removes_pending_verification_when_email_delivery_fails() {
    init_tracing();

    let sender = Arc::new(MockDeleteAccountVerificationSender::failing());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user_id, token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({ "password": TEST_PASSWORD }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let sent = sender
        .sent()
        .expect("failed delivery should retain the generated token in the mock");
    assert!(
        ctx.store()
            .find_verification_by_identifier(&format!("delete-user:{}", sent.token))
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

#[actix_web::test]
async fn delete_user_callback_deletes_account_and_redirects() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user_id, session_token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    // ----- Request Deletion
    let request = post_auth_request(&session_token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": TEST_PASSWORD,
            "callbackURL": "/account-deleted",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Complete Deletion
    let verification_url = sender.sent().unwrap().url;
    let request = auth_request(&session_token)
        .uri(&verification_url)
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        (AUTH_ORIGIN.to_owned() + "/account-deleted").as_str()
    );
    assert!(response.headers().contains_key(header::SET_COOKIE));

    // ----- Verify Deletion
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
async fn delete_user_callback_rejects_another_users_session() {
    init_tracing();

    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (first_user_id, first_token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (second_user_id, second_token) =
        create_user_with_password_and_session(&ctx, "another@example.com", TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    let request = post_auth_request(&first_token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({ "password": TEST_PASSWORD }))
        .to_request();
    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let sent = sender
        .sent()
        .expect("verification email should have been sent");

    let request = auth_request(&second_token)
        .uri(&format!(
            "{AUTH_BASE_PATH}/delete-user/callback?token={}",
            sent.token
        ))
        .to_request();
    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    for user_id in [&first_user_id, &second_user_id] {
        assert!(
            ctx.store()
                .find_user_by_id(user_id)
                .await
                .unwrap()
                .is_some()
        );
    }
}

#[actix_web::test]
async fn delete_user_callback_returns_success_without_redirect() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockDeleteAccountVerificationSender::new());
    let ctx = create_context_with_deletion_sender(sender.clone()).await;
    let (user_id, session_token) =
        create_user_with_password_and_session(&ctx, TEST_EMAIL, TEST_PASSWORD).await;
    let (app, ctx) = init_app!(ctx);

    // ----- Request Deletion
    let request = post_auth_request(&session_token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": TEST_PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Complete Deletion
    let verification_url = sender.sent().unwrap().url;
    let request = auth_request(&session_token)
        .uri(&verification_url)
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    // ----- Verify Deletion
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
async fn delete_user_rejects_invalid_callback_url() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (_, token) = create_user_with_session(&ctx, TEST_EMAIL).await;
    let (app, _) = init_app!(ctx);

    // ----- Request Deletion
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": TEST_PASSWORD,
            "callbackURL": "https://evil.example.com",
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn delete_user_rejects_unknown_request_fields() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_deletion().await;
    let (_, token) = create_user_with_session(&ctx, TEST_EMAIL).await;
    let (app, _) = init_app!(ctx);

    // ----- Delete User
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/delete-user"))
        .set_json(json!({
            "password": TEST_PASSWORD,
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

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
            "password": TEST_PASSWORD,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn delete_user_callback_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context_with_deletion().await);

    // ----- Complete Deletion
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/delete-user/callback?token=invalid"
        ))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
