use actix_web::{
    http::{StatusCode, header},
    test,
};
use serde_json::{Value, json};

use crate::common::{
    helpers::{call, seed_session, seed_user, test_app},
    log::init_tracing,
    mock::TestDatabase,
};

// -------------------- Update User --------------------

#[actix_web::test]
async fn update_user_changes_name_and_image() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);
    let store = database.to_authr_store();

    let sign_up = call!(
        app,
        POST,
        "/api/auth/sign-up",
        json = json!({
            "name": "Test User",
            "email": "test@example.com",
            "password": "password123"
        })
    );
    assert_eq!(sign_up.status(), StatusCode::CREATED);
    let sign_up_body: Value = test::read_body_json(sign_up).await;
    let token = sign_up_body["token"].as_str().unwrap().to_string();
    let user_id = sign_up_body["user"]["id"].as_str().unwrap().to_string();

    // ----- Send update request
    let response = call!(
        app,
        POST,
        "/api/auth/update-user",
        json = json!({
            "name": "Updated User",
            "image": "https://example.com/image.jpg"
        }),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["status"], true);
    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["image"], "https://example.com/image.jpg");

    let stored_user = store.find_user_by_id(&user_id).await.unwrap().unwrap();
    assert_eq!(stored_user.name, "Updated User");
    assert_eq!(
        stored_user.image.as_deref(),
        Some("https://example.com/image.jpg")
    );
}

#[actix_web::test]
async fn update_user_can_clear_image() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);

    let sign_up = call!(
        app,
        POST,
        "/api/auth/sign-up",
        json = json!({
            "name": "Test User",
            "email": "test@example.com",
            "password": "password123",
            "image": "https://example.com/image.jpg"
        })
    );
    let sign_up_body: Value = test::read_body_json(sign_up).await;
    let token = sign_up_body["token"].as_str().unwrap();

    let response = call!(
        app,
        POST,
        "/api/auth/update-user",
        json = json!({"image": null}),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["user"]["image"], Value::Null);
}

#[actix_web::test]
async fn update_user_rejects_email_and_empty_updates() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);

    let sign_up = call!(
        app,
        POST,
        "/api/auth/sign-up",
        json = json!({
            "name": "Test User",
            "email": "test@example.com",
            "password": "password123"
        })
    );
    let sign_up_body: Value = test::read_body_json(sign_up).await;
    let token = sign_up_body["token"].as_str().unwrap();

    let email_response = call!(
        app,
        POST,
        "/api/auth/update-user",
        json = json!({"email": "new@example.com"}),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );
    assert_eq!(email_response.status(), StatusCode::BAD_REQUEST);

    let empty_response = call!(
        app,
        POST,
        "/api/auth/update-user",
        json = json!({}),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );
    assert_eq!(empty_response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Change Password --------------------

#[actix_web::test]
async fn change_password_updates_credential_and_revokes_other_sessions() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);
    let store = database.to_authr_store();

    let sign_up = call!(
        app,
        POST,
        "/api/auth/sign-up",
        json = json!({
            "name": "Test User",
            "email": "test@example.com",
            "password": "password123"
        })
    );
    let sign_up_body: Value = test::read_body_json(sign_up).await;
    let token = sign_up_body["token"].as_str().unwrap().to_string();
    let user_id: uuid::Uuid = sign_up_body["user"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let other_session = seed_session(&database, user_id).await;

    let response = call!(
        app,
        POST,
        "/api/auth/change-password",
        json = json!({
            "currentPassword": "password123",
            "newPassword": "newPassword123",
            "revokeOtherSessions": true
        }),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["token"], Value::Null);

    assert!(store.find_session_by_token(&token).await.unwrap().is_some());
    assert!(
        store
            .find_session_by_token(&other_session.token)
            .await
            .unwrap()
            .is_none()
    );

    let sign_in = call!(
        app,
        POST,
        "/api/auth/sign-in/email",
        json = json!({"email": "test@example.com", "password": "newPassword123"})
    );
    assert_eq!(sign_in.status(), StatusCode::OK);

    let old_password_sign_in = call!(
        app,
        POST,
        "/api/auth/sign-in/email",
        json = json!({"email": "test@example.com", "password": "password123"})
    );
    assert_eq!(old_password_sign_in.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn change_password_rejects_wrong_current_password() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);

    let sign_up = call!(
        app,
        POST,
        "/api/auth/sign-up",
        json = json!({
            "name": "Test User",
            "email": "test@example.com",
            "password": "password123"
        })
    );
    let sign_up_body: Value = test::read_body_json(sign_up).await;
    let token = sign_up_body["token"].as_str().unwrap();

    let response = call!(
        app,
        POST,
        "/api/auth/change-password",
        json = json!({
            "currentPassword": "wrong-password",
            "newPassword": "newPassword123"
        }),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Set Password --------------------

#[actix_web::test]
async fn set_password_creates_credential_for_passwordless_user() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);
    let store = database.to_authr_store();

    let user = seed_user(&database, "Test User", "test@example.com").await;
    let session = seed_session(&database, user.id).await;

    let response = call!(
        app,
        POST,
        "/api/auth/set-password",
        json = json!({"newPassword": "newPassword123"}),
        headers = [(header::COOKIE, format!("authr_session={}", session.token))]
    );

    assert_eq!(response.status(), StatusCode::OK);
    let accounts = store
        .find_accounts_by_user_id(&user.id.to_string())
        .await
        .unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].provider_id, "credential");
    assert!(accounts[0].password_hash.is_some());
}

// -------------------- Delete User --------------------

#[actix_web::test]
async fn delete_user_removes_user_accounts_and_sessions_and_clears_cookie() {
    // ----- Setup
    init_tracing();

    let database = TestDatabase::default();
    let app = test_app!(database);
    let store = database.to_authr_store();

    let sign_up = call!(
        app,
        POST,
        "/api/auth/sign-up",
        json = json!({
            "name": "Test User",
            "email": "test@example.com",
            "password": "password123"
        })
    );
    let sign_up_body: Value = test::read_body_json(sign_up).await;
    let token = sign_up_body["token"].as_str().unwrap().to_string();
    let user_id = sign_up_body["user"]["id"].as_str().unwrap().to_string();

    let response = call!(
        app,
        POST,
        "/api/auth/delete-user",
        json = json!({"password": "password123"}),
        headers = [(header::COOKIE, format!("authr_session={token}"))]
    );

    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("Max-Age=0"));
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["success"], true);
    assert_eq!(body["message"], "User deleted");

    assert!(store.find_user_by_id(&user_id).await.unwrap().is_none());
    assert!(
        store
            .find_accounts_by_user_id(&user_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .find_sessions_by_user_id(&user_id)
            .await
            .unwrap()
            .is_empty()
    );
}
