use actix_web::{
    http::{StatusCode, header},
    test,
};
use serde_json::{Value, json};

mod common;
use crate::common::{
    AUTH_BASE_PATH, auth_request, create_context, create_session_for_email,
    create_user_with_session, log::init_tracing, post_auth_request, unauthenticated_post_request,
    unauthenticated_request,
};

// -------------------- Get Session --------------------

#[actix_web::test]
async fn get_session_returns_null_without_a_cookie() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Get Session
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/get-session"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), Value::Null);
}

#[actix_web::test]
async fn get_session_returns_session_and_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Get Session
    let request = auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/get-session"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["user"]["email"], "test@example.com");
    assert_eq!(body["user"]["name"], "Test User");
    assert!(body["user"]["id"].is_string());

    assert!(body["session"]["id"].is_string());
    assert_eq!(body["session"]["userId"], body["user"]["id"]);
    assert!(body["session"]["createdAt"].is_string());
    assert!(body["session"]["expiresAt"].is_string());

    // Session tokens must never be exposed in the response.
    assert!(body.get("token").is_none());
    assert!(body["session"].get("token").is_none());
}

#[actix_web::test]
async fn get_session_returns_null_and_clears_cookie_for_unknown_token() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Get Session
    let request = auth_request("unknown-session-token")
        .uri(&format!("{AUTH_BASE_PATH}/get-session"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = test::read_body(response).await;
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), Value::Null);
}

// -------------------- List Sessions --------------------

#[actix_web::test]
async fn list_sessions_returns_all_active_user_sessions() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user_id, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let additional_token = create_session_for_email(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- List Sessions
    let request = auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/list-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();
    let sessions = body["sessions"].as_array().unwrap();

    assert_eq!(sessions.len(), 2);

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap()
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap()
        .unwrap();

    assert!(sessions.iter().any(|session| {
        session["id"] == current_session.id.to_string() && session["userId"] == user_id
    }));

    assert!(sessions.iter().any(|session| {
        session["id"] == additional_session.id.to_string() && session["userId"] == user_id
    }));

    // Session tokens must not be exposed.
    for session in sessions {
        assert!(session.get("token").is_none());
    }
}

#[actix_web::test]
async fn list_sessions_does_not_return_another_users_sessions() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    create_user_with_session(&ctx, "other@example.com").await;

    let (app, _) = init_app!(ctx);

    // ----- List Sessions
    let request = auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/list-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);
}

#[actix_web::test]
async fn list_sessions_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- List Sessions
    let request = unauthenticated_request()
        .uri(&format!("{AUTH_BASE_PATH}/list-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Revoke Session --------------------

#[actix_web::test]
async fn revoke_session_deletes_owned_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let token_to_revoke = create_session_for_email(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": token_to_revoke }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let session = ctx
        .store()
        .find_session_by_token(&token_to_revoke)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[actix_web::test]
async fn revoke_session_returns_false_for_unknown_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": "unknown-session-token" }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": false }));
}

#[actix_web::test]
async fn revoke_session_does_not_revoke_another_users_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (_, other_token) = create_user_with_session(&ctx, "other@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": other_token }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": false }));

    let session = ctx
        .store()
        .find_session_by_token(&other_token)
        .await
        .unwrap();

    assert!(session.is_some());
}

#[actix_web::test]
async fn revoke_session_clears_cookie_when_revoking_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Current Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": current_token }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    assert!(session.is_none());
}

#[actix_web::test]
async fn revoke_session_rejects_unknown_request_fields() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let (app, _) = init_app!(ctx);

    // ----- Revoke Session
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({
            "token": "unknown-session-token",
            "unexpected": true,
        }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn revoke_session_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Revoke Session
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/revoke-session"))
        .set_json(json!({ "token": "some-session-token" }))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Revoke All Sessions --------------------

#[actix_web::test]
async fn revoke_sessions_deletes_all_user_sessions_and_clears_cookie() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let additional_token = create_session_for_email(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Sessions
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap();

    assert!(current_session.is_none());
    assert!(additional_session.is_none());
}

#[actix_web::test]
async fn revoke_sessions_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Revoke Sessions
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/revoke-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// -------------------- Revoke Other Sessions --------------------

#[actix_web::test]
async fn revoke_other_sessions_preserves_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (_, current_token) = create_user_with_session(&ctx, "test@example.com").await;
    let additional_token = create_session_for_email(&ctx, "test@example.com").await;

    let (app, ctx) = init_app!(ctx);

    // ----- Revoke Other Sessions
    let request = post_auth_request(&current_token)
        .uri(&format!("{AUTH_BASE_PATH}/revoke-other-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::OK);

    let body = test::read_body(response).await;
    let body: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body, json!({ "success": true }));

    let current_session = ctx
        .store()
        .find_session_by_token(&current_token)
        .await
        .unwrap();

    let additional_session = ctx
        .store()
        .find_session_by_token(&additional_token)
        .await
        .unwrap();

    assert!(current_session.is_some());
    assert!(additional_session.is_none());
}

#[actix_web::test]
async fn revoke_other_sessions_requires_authentication() {
    init_tracing();

    // ----- Setup
    let (app, _) = init_app!(create_context().await);

    // ----- Revoke Other Sessions
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/revoke-other-sessions"))
        .to_request();

    let response = test::call_service(&app, request).await;

    // ----- Verify Response
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
