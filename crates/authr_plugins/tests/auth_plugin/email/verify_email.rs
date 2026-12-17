use std::{error::Error, sync::Arc};

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{
        cookies::SESSION_COOKIE_NAME,
        database::operations::AuthDatabaseOperations,
        handlers::email::{
            EMAIL_CHANGE_CONFIRMATION, EMAIL_CHANGE_VERIFICATION, VERIFICATION_PREFIX_EMAIL,
            VERIFY_EMAIL_PATH,
        },
        types::Verification,
    },
    common::SqlxPool,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::{
    common::{
        AuthrTestBuilder, BACKEND_ORIGIN, BASE_PATH, CALLBACK_URL, ENCODED_CALLBACK_URL,
        FRONTEND_ORIGIN, TEST_EMAIL, create_pool,
    },
    utils::{fixtures::seed_user, integrations::MockEmailVerificationSender, log::init_tracing},
};

// -------------------- Request Helper --------------------

pub async fn request_verify_email(
    router: &Router,
    token: Option<&str>,
    query: &str,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN, BASE_PATH, VERIFY_EMAIL_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("{SESSION_COOKIE_NAME}={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, headers, body)
}

// -------------------- Successful Verification --------------------

#[tokio::test]
async fn verify_email_verifies_unverified_user() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}valid"),
        user.id.to_string(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, body) = request_verify_email(&router, None, "token=valid").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["emailVerified"], true);

    // Database - User record
    assert!(
        store.find_user_by_id(&user.id.to_string())
            .await?
            .unwrap()
            .email_verified
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_consumes_verification() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}once"),
        user.id.to_string(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=once").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Verification record
    assert!(
        store.find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}once"))
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_does_not_update_already_verified_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let mut user = seed_user(store, TEST_EMAIL).await;
    user.email_verified = true;
    let user = store.update_user(user).await?.unwrap();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}already"),
        user.id.to_string(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, body) = request_verify_email(&router, None, "token=already").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["emailVerified"], true);

    Ok(())
}

#[tokio::test]
async fn verify_email_updates_user_once() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}one"),
        user.id.to_string(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=one").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - User record
    assert!(
        store.find_user_by_id(&user.id.to_string())
            .await?
            .unwrap()
            .email_verified
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_returns_user_when_no_callback_url() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}json"),
        user.id.to_string(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, body) = request_verify_email(&router, None, "token=json").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], TEST_EMAIL);

    Ok(())
}

#[tokio::test]
async fn verify_email_redirects_after_successful_verification()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}redirect"),
        user.id.to_string(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, headers, _) = request_verify_email(
        &router,
        None,
        &format!("token=redirect&callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers.get("location").unwrap(), CALLBACK_URL);

    Ok(())
}

// -------------------- Email Change Verification --------------------

#[tokio::test]
async fn verify_email_handles_existing_email_change_verification()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_VERIFICATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}change"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, body) = request_verify_email(&router, None, "token=change").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], "new@example.com");

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_email_change_for_missing_user()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let value = json!({
        "request_type": EMAIL_CHANGE_VERIFICATION,
        "user_id": "00000000-0000-0000-0000-000000000001",
        "current_email": "old@example.com",
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}missing"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=missing").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_email_change_when_current_email_changed()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    let mut user = seed_user(store, TEST_EMAIL).await;
    user.email = "other@example.com".to_owned();
    let user = store.update_user(user).await?.unwrap();

    let value = json!({
        "request_type": EMAIL_CHANGE_VERIFICATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}stale"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=stale").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn verify_email_handles_confirmation_at_current_address()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_CONFIRMATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}confirm"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=confirm").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);

    // Email
    assert_eq!(sender.sent().unwrap().email, "new@example.com");

    Ok(())
}

#[tokio::test]
async fn verify_email_requires_sender_for_confirmation_flow()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_CONFIRMATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}nosender"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=nosender").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    Ok(())
}

#[tokio::test]
async fn verify_email_sends_second_stage_verification_to_new_address()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_CONFIRMATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}second"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=second").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);

    // Email
    assert_eq!(sender.sent().unwrap().email, "new@example.com");

    Ok(())
}

#[tokio::test]
async fn verify_email_removes_second_stage_verification_when_delivery_fails()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());

    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.sender = Some(sender.clone());
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_CONFIRMATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}secondfail"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=secondfail").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    // Database - Second-stage verification record
    let sent = sender.sent().unwrap();

    assert!(
        store.find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
            .await?
            .is_none()
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_unknown_email_change_request_type()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": "unsupported",
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}unsupported"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=unsupported").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_email_change_when_new_address_is_taken()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    seed_user(store, "taken@example.com").await;

    let value = json!({
        "request_type": EMAIL_CHANGE_VERIFICATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "taken@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}taken"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=taken").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::CONFLICT);

    Ok(())
}

#[tokio::test]
async fn verify_email_updates_email_after_second_stage_verification()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_VERIFICATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}final"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=final").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - User record
    assert_eq!(
        store.find_user_by_id(&user.id.to_string())
            .await?
            .unwrap()
            .email,
        "new@example.com"
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_does_not_create_session_for_email_change()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
            config.authentication.email_verification.auto_sign_in = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    let value = json!({
        "request_type": EMAIL_CHANGE_VERIFICATION,
        "user_id": user.id.to_string(),
        "current_email": TEST_EMAIL,
        "new_email": "new@example.com",
    })
    .to_string();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}nosession"),
        value,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    let sessions_before = store
        .find_sessions_by_user_id(&user.id.to_string())
        .await?
        .len();

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=nosession").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::OK);

    // Database - Session records
    assert_eq!(
        store.find_sessions_by_user_id(&user.id.to_string())
            .await?
            .len(),
        sessions_before
    );

    Ok(())
}

// -------------------- Invalid Verification --------------------

#[tokio::test]
async fn verify_email_rejects_disabled_feature() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin()
        .build()
        .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=missing").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::FORBIDDEN);

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_unknown_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=unknown").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_expired_token() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}expired"),
        user.id.to_string(),
        Utc::now() - Duration::minutes(1),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=expired").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_missing_user() -> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}nouser"),
        "00000000-0000-0000-0000-000000000001".to_owned(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(&router, None, "token=nouser").await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::NOT_FOUND);

    Ok(())
}

#[tokio::test]
async fn verify_email_redirects_invalid_token_with_error_code()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    // ----- Execute
    let (status, headers, _) = request_verify_email(
        &router,
        None,
        &format!("token=invalid&callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        headers
            .get("location")
            .unwrap()
            .to_str()?
            .contains("error=INVALID_TOKEN")
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_redirects_expired_token_with_error_code()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();
    let user = seed_user(store, TEST_EMAIL).await;

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}expiredredirect"),
        user.id.to_string(),
        Utc::now() - Duration::minutes(1),
    ))
    .await?;

    // ----- Execute
    let (status, headers, _) = request_verify_email(
        &router,
        None,
        &format!("token=expiredredirect&callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        headers
            .get("location")
            .unwrap()
            .to_str()?
            .contains("error=TOKEN_EXPIRED")
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_redirects_missing_user_with_error_code()
-> Result<(), Box<dyn Error + Send + Sync>> {
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    let store = router.get_app_data::<AuthrStore<SqlxPool>>().unwrap();

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_EMAIL}missingredirect"),
        "00000000-0000-0000-0000-000000000001".to_owned(),
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    // ----- Execute
    let (status, headers, _) = request_verify_email(
        &router,
        None,
        &format!("token=missingredirect&callbackURL={ENCODED_CALLBACK_URL}"),
    )
    .await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        headers
            .get("location")
            .unwrap()
            .to_str()?
            .contains("error=USER_NOT_FOUND")
    );

    Ok(())
}

#[tokio::test]
async fn verify_email_rejects_disallowed_callback_url() -> Result<(), Box<dyn Error + Send + Sync>>
{
    init_tracing();

    // ----- Setup
    let router = AuthrTestBuilder::new(create_pool().await?)
        .auth_plugin_with(|config| {
            config.authentication.email_verification.enabled = true;
        })
        .build()
        .await?;

    // ----- Execute
    let (status, _, _) = request_verify_email(
        &router,
        None,
        "token=missing&callbackURL=https%3A%2F%2Fevil.example",
    )
    .await;

    // ----- Verify
    // Response
    assert_eq!(status, StatusCode::BAD_REQUEST);

    Ok(())
}
