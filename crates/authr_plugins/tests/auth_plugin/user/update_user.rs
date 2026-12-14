use std::error::Error;

use authr_core::AuthrPool;
use authr_plugins::{auth::database::operations::AuthDatabaseOperations, common::SqlxPool};
use serde_json::{Value, json};
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{BACKEND_ORIGIN, TEST_EMAIL, authenticated_router, create_authr, create_pool},
    utils::{log::init_tracing, with_auth},
};

const UPDATE_USER_PATH: &str = "/api/update-user";

async fn update_user(router: &Router, token: &str, body: Value) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::patch()
        .uri(format!("{BACKEND_ORIGIN}{UPDATE_USER_PATH}"))
        .insert_header(("cookie", format!("authr_session={token}")))
        .set_json(body);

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
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({"name": "Updated User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["name"], "Updated User");

    // Database - User record
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.name, "Updated User");

    Ok(())
}

#[tokio::test]
async fn update_user_updates_image() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(
        &router,
        &token,
        json!({"image": "https://example.com/avatar.png"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["image"], "https://example.com/avatar.png");

    // Database - User record
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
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
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let token = response.token.unwrap();

    let (seed_status, _) = update_user(
        &router,
        &token,
        json!({"image": "https://example.com/avatar.png"}),
    )
    .await;
    assert_eq!(seed_status, StatusCode::OK);

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({"image": null})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert!(body["user"]["image"].is_null());

    // Database - User record
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.image, None);

    Ok(())
}

#[tokio::test]
async fn update_user_preserves_image_when_omitted() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let token = response.token.unwrap();

    let image = "https://example.com/avatar.png";

    let (seed_status, _) = update_user(&router, &token, json!({"image": image})).await;
    assert_eq!(seed_status, StatusCode::OK);

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({"name": "Updated User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["image"], image);

    // Database - User record
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.image.as_deref(), Some(image));

    Ok(())
}

#[tokio::test]
async fn update_user_updates_name_and_image_together() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;
    let pool = router.get_app_data::<AuthrPool<SqlxPool>>().unwrap();

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(
        &router,
        &token,
        json!({"name": "Updated User", "image": "https://example.com/new.png"}),
    )
    .await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["name"], "Updated User");
    assert_eq!(body["user"]["image"], "https://example.com/new.png");

    // Database - User record
    let user = pool.find_user_by_email(TEST_EMAIL).await?.unwrap();
    assert_eq!(user.name, "Updated User");
    assert_eq!(user.image.as_deref(), Some("https://example.com/new.png"));

    Ok(())
}

// -------------------- Input Validation --------------------

#[tokio::test]
async fn update_user_rejects_empty_update() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({})).await;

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
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({"name": "   "})).await;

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
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({"name": "A Valid Name"})).await;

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
    let router = with_auth(create_authr(create_pool().await?, |_| {})?, |_| {})
        .build()
        .await?;

    // ----- Execute
    let request = TestRequest::patch()
        .uri(format!("{BACKEND_ORIGIN}{UPDATE_USER_PATH}"))
        .set_json(json!({"name": "Updated User"}));
    let response = call_service(&router, request).await.unwrap();

    // ----- Verify

    // Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}

// -------------------- Response --------------------

#[tokio::test]
async fn update_user_returns_updated_user() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let (router, response) = authenticated_router(with_auth(
        create_authr(create_pool().await?, |_| {})?,
        |_| {},
    ))
    .await?;

    let token = response.token.unwrap();

    // ----- Execute
    let (status, body) = update_user(&router, &token, json!({"name": "Response User"})).await;

    // ----- Verify

    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], TEST_EMAIL);
    assert_eq!(body["user"]["name"], "Response User");
    assert!(body["user"]["id"].is_string());

    Ok(())
}
