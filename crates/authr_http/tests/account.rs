use actix_web::{
    http::{StatusCode, header},
    test as actix_test,
};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use authr_http::cookies::{SESSION_COOKIE_NAME, oauth_binding_cookie_name};

mod common;
use crate::common::{
    AUTH_BASE_PATH, TEST_EMAIL, auth_request, create_context, create_session_for_user_id,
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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

#[tokio::test]
async fn link_social_account_completes_callback_with_browser_binding_cookie() {
    // ----- Setup
    init_tracing();

    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let user = create_user(&ctx, TEST_EMAIL, true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, ctx) = init_app!(ctx);

    // ----- Initiate Account Linking
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/link-account"))
        .set_json(json!({
            "provider": "test",
            "disableRedirect": true,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Retrieve Browser Binding Cookie
    let binding_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // ----- Extract OAuth State
    let body: Value = actix_test::read_body_json(response).await;
    let authorization_url = Url::parse(body["url"].as_str().unwrap()).unwrap();

    let state = authorization_url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .unwrap();

    let binding_cookie_name = oauth_binding_cookie_name(&state);
    assert!(binding_cookie.starts_with(&format!("{binding_cookie_name}=")));

    // ----- Verify Persisted OAuth Transaction
    let transaction = ctx
        .store()
        .find_verification_by_identifier(&format!("oauth:{state}"))
        .await
        .unwrap()
        .expect("account-link transaction should be persisted");

    let transaction: Value = serde_json::from_str(&transaction.value).unwrap();

    assert_eq!(transaction["link"]["userId"], user.id.to_string());
    assert_eq!(transaction["link"]["sessionId"], session.id.to_string());

    // ----- Complete OAuth Callback
    let cookie_header = format!("{SESSION_COOKIE_NAME}={}; {binding_cookie}", session.token);

    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/callback/test?code=test-code&state={state}"
        ))
        .insert_header((header::COOKIE, cookie_header))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Verify Linked Account Response
    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["accounts"]["providerId"], "test");
    assert_eq!(body["accounts"]["accountId"], "provider-user-123");
    assert_eq!(body["accounts"]["userId"], user.id.to_string());

    // ----- Verify Persisted Account
    let account = ctx
        .store()
        .find_account_by_provider("test", "provider-user-123")
        .await
        .unwrap()
        .expect("linked provider account should be persisted");

    assert_eq!(account.user_id, user.id);

    // ----- Verify OAuth Transaction Was Consumed
    assert!(
        ctx.store()
            .find_verification_by_identifier(&format!("oauth:{state}"))
            .await
            .unwrap()
            .is_none()
    );

    // ----- Verify OAuth Provider Requests
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;
}

#[tokio::test]
async fn link_social_account_callback_clears_cookie_after_provider_error() {
    // ----- Setup
    init_tracing();

    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let user = create_user(&ctx, TEST_EMAIL, true).await;
    let session = create_session_for_user_id(&ctx, user.id).await;

    let (app, ctx) = init_app!(ctx);

    // ----- Initiate Account Linking
    let request = post_auth_request(&session.token)
        .uri(&format!("{AUTH_BASE_PATH}/link-account"))
        .set_json(json!({
            "provider": "test",
            "disableRedirect": true,
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Retrieve Browser Binding Cookie
    let binding_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // ----- Extract OAuth State
    let body: Value = actix_test::read_body_json(response).await;
    let authorization_url = Url::parse(body["url"].as_str().unwrap()).unwrap();

    let state = authorization_url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .unwrap();

    // ----- Simulate OAuth Provider Error
    let request = unauthenticated_request()
        .uri(&format!(
            "{AUTH_BASE_PATH}/callback/test?error=access_denied&error_description=cancelled&state={state}"
        ))
        .insert_header((header::COOKIE, binding_cookie))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // ----- Verify Browser Binding Cookie Is Cleared
    let removal_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();

    assert!(removal_cookie.contains("Max-Age=0"));

    // ----- Verify Provider Error Response
    let body: Value = actix_test::read_body_json(response).await;

    assert_eq!(body["error"], "access_denied");
    assert_eq!(body["errorDescription"], "cancelled");

    // ----- Verify OAuth Transaction Was Consumed
    assert!(
        ctx.store()
            .find_verification_by_identifier(&format!("oauth:{state}"))
            .await
            .unwrap()
            .is_none()
    );
}

// -------------------- Unlink Account --------------------

#[tokio::test]
async fn unlink_account_returns_success_response() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    init_tracing();

    // ----- Setup
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;

    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
    assert_eq!(response["email"], TEST_EMAIL);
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
    let user = create_user(&ctx, TEST_EMAIL, true).await;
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
