use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME, database::operations::AuthDatabaseOperations,
        handlers::user::UPDATE_USER_PATH,
    },
    common::SqlxPool,
};
use serde_json::{Value, json};
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
    },
    utils::{
        fixtures::{seed_session, seed_user},
        log::init_tracing,
    },
};

async fn request_update_user(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::patch()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, UPDATE_USER_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("{SESSION_COOKIE_NAME}={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}

// -------------------- Successful Updates --------------------

#[tokio::test]
async fn update_user_updates_name() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) =
        request_update_user(&router, Some(&token), json!({"name": "Updated User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["name"], "Updated User");

    // Database - User record
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.name, "Updated User");

    Ok(())
}

#[tokio::test]
async fn update_user_updates_image() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_update_user(
        &router,
        Some(&token),
        json!({"image": "https://example.com/avatar.png"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["image"], "https://example.com/avatar.png");

    // Database - User record
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(
        user.image.as_deref(),
        Some("https://example.com/avatar.png")
    );

    Ok(())
}

#[tokio::test]
async fn update_user_removes_image_when_null() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let (seed_status, _) = request_update_user(
        &router,
        Some(&token),
        json!({"image": "https://example.com/avatar.png"}),
    )
    .await;
    assert_eq!(seed_status, StatusCode::OK);

    // ----- Execute
    let (status, body) = request_update_user(&router, Some(&token), json!({"image": null})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body["user"]["image"].is_null());

    // Database - User record
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.image, None);

    Ok(())
}

#[tokio::test]
async fn update_user_preserves_image_when_omitted() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    let image = "https://example.com/avatar.png";

    let (seed_status, _) =
        request_update_user(&router, Some(&token), json!({"image": image})).await;
    assert_eq!(seed_status, StatusCode::OK);

    // ----- Execute
    let (status, body) =
        request_update_user(&router, Some(&token), json!({"name": "Updated User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["image"], image);

    // Database - User record
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.image.as_deref(), Some(image));

    Ok(())
}

#[tokio::test]
async fn update_user_updates_name_and_image_together() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_update_user(
        &router,
        Some(&token),
        json!({"name": "Updated User", "image": "https://example.com/new.png"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["image"], "https://example.com/new.png");

    // Database - User record
    let user = store.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.name, "Updated User");
    assert_eq!(user.image.as_deref(), Some("https://example.com/new.png"));

    Ok(())
}

// -------------------- Input Validation --------------------

#[tokio::test]
async fn update_user_rejects_empty_update() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_update_user(&router, Some(&token), json!({})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "No fields to update");

    Ok(())
}

#[tokio::test]
async fn update_user_rejects_invalid_name() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) = request_update_user(&router, Some(&token), json!({"name": "   "})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "Invalid name");

    Ok(())
}

#[tokio::test]
async fn update_user_accepts_valid_name() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) =
        request_update_user(&router, Some(&token), json!({"name": "A Valid Name"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["name"], "A Valid Name");

    Ok(())
}

// -------------------- Authentication --------------------

#[tokio::test]
async fn update_user_rejects_missing_authenticated_session()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _) = request_update_user(&router, None, json!({"name": "Updated User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    Ok(())
}

// -------------------- Response --------------------

#[tokio::test]
async fn update_user_returns_updated_user() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;
    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let user = seed_user(store, TEST_EMAIL).await;
    let token = seed_session(store, &user).await;

    // ----- Execute
    let (status, body) =
        request_update_user(&router, Some(&token), json!({"name": "Response User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], TEST_EMAIL);
    assert_eq!(body["user"]["name"], "Response User");
    assert!(body["user"]["id"].is_string());

    Ok(())
}
