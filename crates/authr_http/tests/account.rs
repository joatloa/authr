use actix_web::{App, http::header, test as actix_test, web};
use chrono::Duration;
use serde_json::{Value, json};
use uuid::Uuid;

use authr_common::types::{Account, Session, User};
use authr_core::context::AuthrContext;
use authr_database::redb::RedbDatabase;
use authr_http::{middleware::rate_limit::RateLimiter, router};

mod common;

use common::{
    create_context,
    log::init_tracing,
    oauth::{ACCESS_TOKEN, MockOAuth},
};

// -------------------- Constants --------------------

const AUTH_BASE_PATH: &str = "/api/auth";
const REQUEST_ORIGIN: &str = "https://auth.example.com";
const SESSION_COOKIE: &str = "authr_session";

// -------------------- Helpers --------------------

/// Creates a user and an authenticated session in the test database.
async fn create_user_and_session(ctx: &AuthrContext<RedbDatabase>) -> (User, Session) {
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

/// Creates a social account belonging to the specified user.
async fn create_social_account(
    ctx: &AuthrContext<RedbDatabase>,
    user_id: Uuid,
    account_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
) -> Account {
    let account = Account::new_social(
        user_id,
        "test".to_owned(),
        account_id.to_owned(),
        access_token.map(str::to_owned),
        refresh_token.map(str::to_owned),
        None,
        None,
        Some("profile email".to_owned()),
        None,
    );

    ctx.store().create_account(account).await.unwrap()
}

/// Builds the application with the authentication router configured.

macro_rules! init_app {
    ($context:expr) => {{
        let ctx = web::Data::new($context);

        let limiter = RateLimiter::new(
            ctx.config().rate_limit.clone(),
            ctx.config().base_path.clone(),
        );

        actix_test::init_service(
            App::new()
                .app_data(ctx.clone())
                .app_data(web::Data::new(limiter))
                .service(web::scope(AUTH_BASE_PATH).configure(router::config::<RedbDatabase>)),
        )
        .await
    }};
}

/// Creates a request containing the headers required by the CSRF middleware.
fn authenticated_request(session: &Session) -> actix_web::test::TestRequest {
    actix_test::TestRequest::default()
        .insert_header((header::HOST, "auth.example.com"))
        .insert_header((header::ORIGIN, REQUEST_ORIGIN))
        .insert_header((
            header::COOKIE,
            format!("{SESSION_COOKIE}={}", session.token),
        ))
}

// -------------------- List Accounts --------------------

#[tokio::test]
async fn list_accounts_returns_accounts_with_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (user, session) = create_user_and_session(&ctx).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account-123",
        Some(ACCESS_TOKEN),
        Some("test-refresh-token"),
    )
    .await;

    let app = init_app!(ctx);

    // ----- List accounts
    let request = authenticated_request(&session)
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

    // Verify the HTTP response uses camelCase field names.
    assert!(returned_account.get("provider_id").is_none());
    assert!(returned_account.get("account_id").is_none());
    assert!(returned_account.get("user_id").is_none());
}

#[tokio::test]
async fn list_accounts_returns_empty_array_when_user_has_no_accounts() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (_, session) = create_user_and_session(&ctx).await;

    let app = init_app!(ctx);

    // ----- List accounts
    let request = authenticated_request(&session)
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
    let (_, session) = create_user_and_session(&ctx).await;

    let app = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/link-account"))
        .method(actix_web::http::Method::POST)
        .set_json(json!({
            "provider": "test",
            "unknownField": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), actix_web::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn link_social_account_rejects_invalid_callback_url() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (_, session) = create_user_and_session(&ctx).await;

    let app = init_app!(ctx);

    // ----- Send request with an untrusted callback URL
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/link-account"))
        .method(actix_web::http::Method::POST)
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://evil.example.com/redirect",
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), actix_web::http::StatusCode::BAD_REQUEST);
}

// -------------------- Unlink Account --------------------

#[tokio::test]
async fn unlink_account_returns_success_response() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (user, session) = create_user_and_session(&ctx).await;

    // Two accounts ensure that unlinking one is allowed by default.
    let account = create_social_account(&ctx, user.id, "provider-account-1", None, None).await;

    create_social_account(&ctx, user.id, "provider-account-2", None, None).await;

    let app = init_app!(ctx);

    // ----- Unlink account
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/unlink-account"))
        .method(actix_web::http::Method::POST)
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
    let (_, session) = create_user_and_session(&ctx).await;

    let app = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/unlink-account"))
        .method(actix_web::http::Method::POST)
        .set_json(json!({
            "accountId": Uuid::new_v4().to_string(),
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), actix_web::http::StatusCode::BAD_REQUEST);
}

// -------------------- Get Access Token --------------------

#[tokio::test]
async fn get_access_token_returns_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let (user, session) = create_user_and_session(&ctx).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("stored-access-token"),
        Some("stored-refresh-token"),
    )
    .await;

    let app = init_app!(ctx);

    // ----- Get access token
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/get-access-token"))
        .method(actix_web::http::Method::POST)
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
    let (_, session) = create_user_and_session(&ctx).await;

    let app = init_app!(ctx);

    // ----- Send request with an unknown field
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/get-access-token"))
        .method(actix_web::http::Method::POST)
        .set_json(json!({
            "accountId": Uuid::new_v4().to_string(),
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), actix_web::http::StatusCode::BAD_REQUEST);
}

// -------------------- Refresh Token --------------------

#[tokio::test]
async fn refresh_token_returns_expected_json_fields() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let ctx = oauth.create_context().await;
    let (user, session) = create_user_and_session(&ctx).await;

    let account = create_social_account(
        &ctx,
        user.id,
        "provider-account",
        Some("old-access-token"),
        Some("old-refresh-token"),
    )
    .await;

    let app = init_app!(ctx);

    // ----- Refresh token
    let request = authenticated_request(&session)
        .uri(&format!("{AUTH_BASE_PATH}/refresh-token"))
        .method(actix_web::http::Method::POST)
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
    let (user, session) = create_user_and_session(&ctx).await;

    let account =
        create_social_account(&ctx, user.id, "provider-account", Some(ACCESS_TOKEN), None).await;

    let app = init_app!(ctx);

    // ----- Get account info
    let request = authenticated_request(&session)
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
    let (_, session) = create_user_and_session(&ctx).await;

    let app = init_app!(ctx);

    // ----- Send request with an unknown query field
    let request = authenticated_request(&session)
        .uri(&format!(
            "{AUTH_BASE_PATH}/account-info?accountId={}&unexpected=true",
            Uuid::new_v4()
        ))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), actix_web::http::StatusCode::BAD_REQUEST);
}

// -------------------- Authentication --------------------

#[tokio::test]
async fn protected_account_route_rejects_missing_session() {
    // ----- Setup
    init_tracing();
    let ctx = create_context().await;
    let app = init_app!(ctx);

    // ----- Send request without a session cookie
    let request = actix_test::TestRequest::get()
        .uri(&format!("{AUTH_BASE_PATH}/list-accounts"))
        .insert_header((header::HOST, "auth.example.com"))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), actix_web::http::StatusCode::UNAUTHORIZED);
}
