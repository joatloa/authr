use actix_web::{
    http::{StatusCode, header},
    test,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};

use authr::core::types::Account;

use crate::common::{
    helpers::{call, seed_account, seed_session, seed_user, test_app},
    log::init_tracing,
    mock::{MockOAuthProvider, TestDatabase},
};

// ----- List Accounts

#[actix_web::test]
async fn list_accounts_returns_owned_account_metadata_without_tokens() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(database);
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    seed_account(
        &database,
        Account::new_social(
            user.id,
            "google".into(),
            "google-subject".into(),
            Some("secret-access-token".into()),
            Some("secret-refresh-token".into()),
            None,
            None,
            Some("openid,email, profile".into()),
            Some("secret-id-token".into()),
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        GET,
        "/api/auth/list-accounts",
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
    let accounts: Value = test::read_body_json(response).await;
    assert_eq!(accounts.as_array().unwrap().len(), 1);
    let google = accounts
        .as_array()
        .unwrap()
        .iter()
        .find(|account| account["providerId"] == "google")
        .unwrap();
    assert_eq!(google["accountId"], "google-subject");
    assert_eq!(google["userId"], user.id.to_string());
    assert_eq!(google["scopes"], json!(["openid", "email", "profile"]));
    assert!(google.get("accessToken").is_none());
    assert!(google.get("refreshToken").is_none());
    assert!(google.get("idToken").is_none());
}

#[actix_web::test]
async fn list_accounts_requires_a_session() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(database);

    // ----- Send request
    let response = call!(app, GET, "/api/auth/list-accounts");

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ----- Unlink Account

#[actix_web::test]
async fn unlink_account_deletes_only_the_selected_owned_account() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);

    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let store = database.to_authr_store();

    let selected = seed_account(
        &database,
        Account::new_social(
            user.id,
            "google".into(),
            "google-1".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;
    let remaining = seed_account(
        &database,
        Account::new_social(
            user.id,
            "google".into(),
            "other-google".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/unlink-account",
        json = json!({"accountId": selected.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response and remaining rows
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["status"], true);
    assert!(
        store
            .find_account_by_id(&selected.id.to_string())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_account_by_id(&remaining.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

#[actix_web::test]
async fn unlink_account_rejects_the_last_account() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(database);
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "google".into(),
            "google-1".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/unlink-account",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn unlink_account_cannot_delete_another_users_account() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(database);
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let other_user = seed_user(&database, "Other User", "other@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            other_user.id,
            "google".into(),
            "other-google".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/unlink-account",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        database
            .to_authr_store()
            .find_account_by_id(&account.id.to_string())
            .await
            .unwrap()
            .is_some()
    );
}

// ----- Access and Refresh Tokens

#[actix_web::test]
async fn get_access_token_returns_the_selected_accounts_token_and_scopes() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(true, MockOAuthProvider::new().into_social_providers())
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "mock".into(),
            "mock-subject".into(),
            Some("access-token".into()),
            Some("refresh-token".into()),
            Some(Utc::now() + Duration::hours(1)),
            None,
            Some("openid,email".into()),
            Some("id-token".into()),
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/get-access-token",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["accessToken"], "access-token");
    assert_eq!(body["idToken"], "id-token");
    assert_eq!(body["scopes"], json!(["openid", "email"]));
}

#[actix_web::test]
async fn get_access_token_refreshes_expired_tokens_and_preserves_unrotated_values() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(true, MockOAuthProvider::new().into_social_providers())
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "mock".into(),
            "mock-subject".into(),
            Some("expired-token".into()),
            Some("refresh-token".into()),
            Some(Utc::now() - Duration::seconds(1)),
            None,
            Some("openid,email".into()),
            Some("old-id-token".into()),
        ),
    )
    .await;
    let store = database.to_authr_store();

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/get-access-token",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response and persisted refresh
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["accessToken"], "refreshed-access-token");
    assert_eq!(body["idToken"], "old-id-token");
    let refreshed = store
        .find_account_by_id(&account.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        refreshed.access_token.as_deref(),
        Some("refreshed-access-token")
    );
    assert_eq!(refreshed.refresh_token.as_deref(), Some("refresh-token"));
    assert_eq!(refreshed.scope.as_deref(), Some("openid,email"));
}

#[actix_web::test]
async fn refresh_token_refreshes_even_when_the_current_token_has_not_expired() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(true, MockOAuthProvider::new().into_social_providers())
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "mock".into(),
            "mock-subject".into(),
            Some("access-token".into()),
            Some("refresh-token".into()),
            Some(Utc::now() + Duration::hours(1)),
            None,
            Some("openid,email".into()),
            Some("id-token".into()),
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/refresh-token",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify refreshed response
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["accessToken"], "refreshed-access-token");
    assert_eq!(body["refreshToken"], "refresh-token");
    assert_eq!(body["scope"], "openid,email");
}

#[actix_web::test]
async fn get_access_token_rejects_an_account_owned_by_another_user() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(true, MockOAuthProvider::new().into_social_providers())
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let other_user = seed_user(&database, "Other User", "other@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            other_user.id,
            "mock".into(),
            "other-subject".into(),
            Some("other-token".into()),
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/get-access-token",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn refresh_token_requires_a_refresh_token() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(true, MockOAuthProvider::new().into_social_providers())
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "mock".into(),
            "mock-subject".into(),
            Some("access-token".into()),
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        POST,
        "/api/auth/refresh-token",
        json = json!({"accountId": account.id}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["code"], "REFRESH_TOKEN_NOT_FOUND");
}

// ----- Account Info

#[actix_web::test]
async fn account_info_returns_provider_profile_and_local_account_identifiers() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(true, MockOAuthProvider::new().into_social_providers())
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "mock".into(),
            "provider-subject".into(),
            Some("access-token".into()),
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        GET,
        &format!("/api/auth/account-info?accountId={}", account.id),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["user"]["email"], "mock@example.com");
    assert_eq!(body["user"]["emailVerified"], true);
    assert_eq!(body["account"]["id"], account.id.to_string());
    assert_eq!(body["account"]["providerId"], "mock");
    assert_eq!(body["account"]["accountId"], "provider-subject");
    assert!(body["data"].is_object());
}

#[actix_web::test]
async fn account_info_rejects_accounts_without_a_configured_social_provider() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(database);
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_credential(user.id, "password-hash".into()),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        GET,
        &format!("/api/auth/account-info?accountId={}", account.id),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["code"], "PROVIDER_NOT_CONFIGURED");
}

#[actix_web::test]
async fn account_info_returns_a_gateway_error_when_provider_lookup_fails() {
    // ----- Setup
    init_tracing();
    let database = TestDatabase::default();
    let app = test_app!(
        database,
        crate::common::helpers::config(
            true,
            MockOAuthProvider::failing_user_info().into_social_providers()
        )
    );
    let user = seed_user(&database, "Account User", "account@example.com").await;
    let session = seed_session(&database, user.id).await;
    let account = seed_account(
        &database,
        Account::new_social(
            user.id,
            "mock".into(),
            "provider-subject".into(),
            Some("access-token".into()),
            None,
            None,
            None,
            None,
            None,
        ),
    )
    .await;

    // ----- Send request
    let response = call!(
        app,
        GET,
        &format!("/api/auth/account-info?accountId={}", account.id),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}
