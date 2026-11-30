use actix_web::{http::StatusCode, test as actix_test};
use serde_json::{Value, json};
use uuid::Uuid;

mod common;
use crate::common::{
    AUTH_BASE_PATH, auth_request, create_context, create_session_for_user_id,
    create_social_account, create_user,
    log::init_tracing,
    oauth::{ACCESS_TOKEN, MockOAuth},
    post_auth_request, unauthenticated_request,
};

// -------------------- List Accounts --------------------

#[tokio::test]
async fn list_accounts_returns_accounts_with_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account-123",
        Some(ACCESS_TOKEN),
        Some("test-refresh-token"),
    )
    .await;

    let (app, _) = init_app!(ctx);

    // ----- List accounts
    let request = auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/list-accounts"))
        .to_request();

    let response: Value = actix_test::call_and_read_body_json(&app, request).await;

    // ----- Verify response
    assert_eq!(response["accounts"].as_array().unwrap().len(), 1);

    let returned_account = &response["accounts"][0];

    assert_eq!(returned_account["id"], account.id.to_string());
    assert_eq!(returned_account["providerId"], "test");
    assert_eq!(returned_account["accountId"], "provider-account-123");
    assert_eq!(returned_account["userId"], user.id.to_string());

    assert!(returned_account.get("provider_id").is_none());
    assert!(returned_account.get("account_id").is_none());
    assert!(returned_account.get("user_id").is_none());
}

#[tokio::test]
async fn list_accounts_returns_empty_array_when_user_has_no_accounts() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- List accounts
    let request = auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/list-accounts"))
        .to_request();

    let response: Value = actix_test::call_and_read_body_json(&app, request).await;

    // ----- Verify response
    assert_eq!(response["accounts"], json!([]));
}

// -------------------- Link Social Account --------------------

#[tokio::test]
async fn link_social_account_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/link-account"))
        .set_json(json!({
            "provider": "test",
            "unknownField": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn link_social_account_rejects_invalid_callback_url() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an untrusted callback URL
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/link-account"))
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://evil.example.com/redirect",
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Unlink Account --------------------

#[tokio::test]
async fn unlink_account_returns_success_response() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    // Two accounts ensure that unlinking one is allowed by default.
    let account = create_social_account(&ctx, user.id, "provider-account-1", None, None).await;

    create_social_account(&ctx, user.id, "provider-account-2", None, None).await;

    let (app, _) = init_app!(ctx);

    // ----- Unlink account
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/unlink-account"))
        .set_json(json!({
            "accountId": account.id.to_string()
        }))
        .to_request();

    let response: Value = actix_test::call_and_read_body_json(&app, request).await;

    // ----- Verify response
    assert_eq!(response, json!({ "success": true }));
}

#[tokio::test]
async fn unlink_account_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/unlink-account"))
        .set_json(json!({
            "accountId": Uuid::new_v4().to_string(),
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Get Access Token --------------------

#[tokio::test]
async fn get_access_token_returns_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("stored-access-token"),
        Some("stored-refresh-token"),
    )
    .await;

    let (app, _) = init_app!(ctx);

    // ----- Get access token
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/get-access-token"))
        .set_json(json!({
            "accountId": account.id.to_string()
        }))
        .to_request();

    let response: Value = actix_test::call_and_read_body_json(&app, request).await;

    // ----- Verify response
    assert_eq!(response["accessToken"], "stored-access-token");
    assert!(response.get("accessTokenExpiresAt").is_some());
    assert!(response.get("idToken").is_some());
    assert_eq!(response["scopes"], json!(["profile", "email"]));

    assert!(response.get("access_token").is_none());
    assert!(response.get("access_token_expires_at").is_none());
}

#[tokio::test]
async fn get_access_token_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/get-access-token"))
        .set_json(json!({
            "accountId": Uuid::new_v4().to_string(),
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Refresh Token --------------------

#[tokio::test]
async fn refresh_token_returns_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("old-access-token"),
        Some("old-refresh-token"),
    )
    .await;

    let (app, _) = init_app!(ctx);

    // ----- Refresh token
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/refresh-token"))
        .set_json(json!({
            "accountId": account.id.to_string()
        }))
        .to_request();

    let response: Value = actix_test::call_and_read_body_json(&app, request).await;

    // ----- Verify response
    assert_eq!(response["accessToken"], ACCESS_TOKEN);
    assert_eq!(response["refreshToken"], "test-refresh-token");
    assert!(response.get("accessTokenExpiresAt").is_some());
    assert_eq!(response["scopes"], json!(["profile", "email"]));

    assert!(response.get("access_token").is_none());
    assert!(response.get("refresh_token").is_none());

    // ----- Verify provider request
    oauth.assert_token_requested().await;
}

// -------------------- Account Info --------------------

#[tokio::test]
async fn account_info_returns_provider_information_with_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let account =
        create_social_account(&ctx, user.id, "provider-account", Some(ACCESS_TOKEN), None).await;

    let (app, _) = init_app!(ctx);

    // ----- Get account info
    let request = auth_request(&session.token)
        .uri(&format!(
            "{AUTH_BASE_PATH}/account-info?accountId={}",
            account.id
        ))
        .to_request();

    let response: Value = actix_test::call_and_read_body_json(&app, request).await;

    // ----- Verify response
    assert_eq!(response["id"], "provider-user-123");
    assert_eq!(response["name"], "Test User");
    assert_eq!(response["email"], "user@example.com");
    assert_eq!(response["image"], "https://example.com/avatar.png");
    assert_eq!(response["emailVerified"], true);

    assert!(response.get("email_verified").is_none());

    // ----- Verify provider request
    oauth.assert_user_info_requested().await;
}

#[tokio::test]
async fn account_info_rejects_unknown_query_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, "user@example.com", true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, _) = init_app!(ctx);

    // ----- Send request with an unknown query field
    let request = auth_request(&session.token)
        .uri(&format!(
            "{AUTH_BASE_PATH}/account-info?accountId={}&unexpected=true",
            Uuid::new_v4()
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Authentication --------------------

#[tokio::test]
async fn protected_account_route_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (app, _) = init_app!(ctx);

    // ----- Send request without a session cookie
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/list-accounts"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
