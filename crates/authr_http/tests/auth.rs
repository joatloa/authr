use actix_web::{
    dev::ServiceResponse,
    http::{StatusCode, header},
    test as actix_test,
};
use serde_json::{Value, json};
use url::Url;

mod common;

use crate::common::{
    AUTH_BASE_PATH, create_context, create_user_with_session, log::init_tracing, oauth::MockOAuth,
    post_auth_request, unauthenticated_post_request, unauthenticated_request,
};

// -------------------- Helpers --------------------

fn response_cookies<B>(response: &ServiceResponse<B>) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect()
}

fn find_cookie<'a>(cookies: &'a [String], prefix: &str) -> &'a str {
    cookies
        .iter()
        .find(|cookie| cookie.starts_with(prefix))
        .unwrap_or_else(|| panic!("Missing cookie with prefix {prefix}"))
}

fn cookie_pair(cookie: &str) -> &str {
    cookie.split(';').next().unwrap()
}

fn has_removal_cookie(cookies: &[String], name: &str) -> bool {
    cookies.iter().any(|cookie| {
        cookie.starts_with(&format!("{name}="))
            && (cookie.contains("Max-Age=0") || cookie.contains("Expires=Thu, 01 Jan 1970"))
    })
}

// -------------------- Email sign-up --------------------

#[actix_web::test]
async fn sign_up_returns_user_token_and_session_cookie() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);

    // ----- Send sign-up request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-up"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User",
            "image": "https://example.com/avatar.png"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let cookies = response_cookies(&response);
    let session_cookie = find_cookie(&cookies, "authr_session=");

    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("Secure"));
    assert!(session_cookie.contains("SameSite=Lax"));
    assert!(session_cookie.contains("Path=/"));

    let body: Value = actix_test::read_body_json(response).await;

    assert!(body["token"].as_str().is_some());
    assert_eq!(body["user"]["email"], "user@example.com");
    assert_eq!(body["user"]["name"], "Test User");
    assert_eq!(body["user"]["image"], "https://example.com/avatar.png");

    // ----- Verify persistence
    let user = ctx
        .store()
        .find_user_by_email("user@example.com")
        .await
        .unwrap();

    assert!(user.is_some());
}

#[actix_web::test]
async fn sign_up_accepts_relative_callback_url() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send sign-up request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-up"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User",
            "callbackURL": "/welcome"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);
}

#[actix_web::test]
async fn sign_up_rejects_external_callback_url() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);

    // ----- Send sign-up request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-up"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User",
            "callbackURL": "https://evil.example.org"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["error"], "Invalid callback URL");

    // ----- Verify no user was created
    let user = ctx
        .store()
        .find_user_by_email("user@example.com")
        .await
        .unwrap();

    assert!(user.is_none());
}

#[actix_web::test]
async fn sign_up_rejects_unknown_request_fields() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send sign-up request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-up"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User",
            "unexpected": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// -------------------- Email sign-in --------------------

#[actix_web::test]
async fn sign_in_returns_user_token_and_session_cookie() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Create user through sign-up
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-up"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "name": "Test User"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Send sign-in request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/email"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let cookies = response_cookies(&response);
    let session_cookie = find_cookie(&cookies, "authr_session=");

    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("Secure"));
    assert!(session_cookie.contains("SameSite=Lax"));

    let body: Value = actix_test::read_body_json(response).await;

    assert!(body["token"].as_str().is_some());
    assert_eq!(body["user"]["email"], "user@example.com");
}

#[actix_web::test]
async fn sign_in_rejects_external_callback_url() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send sign-in request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/email"))
        .set_json(json!({
            "email": "user@example.com",
            "password": "secure-password-123",
            "callbackURL": "https://evil.example.org"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["error"], "Invalid callback URL");
}

// -------------------- Social sign-in --------------------

#[actix_web::test]
async fn sign_in_social_returns_authorization_url_and_binding_cookie() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let (app, _) = init_app!(oauth.create_context().await);

    // ----- Send social sign-in request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/social"))
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://auth.example.com/after-login",
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    let cookies = response_cookies(&response);
    let binding_cookie = find_cookie(&cookies, "authr_oauth_");

    assert!(binding_cookie.contains("HttpOnly"));
    assert!(binding_cookie.contains("Secure"));
    assert!(binding_cookie.contains("SameSite=Lax"));
    assert!(binding_cookie.contains("Max-Age=600"));

    let body: Value = actix_test::read_body_json(response).await;
    let authorization_url = Url::parse(body["url"].as_str().unwrap()).unwrap();

    assert_eq!(
        authorization_url
            .query_pairs()
            .find(|(key, _)| key == "client_id")
            .unwrap()
            .1,
        "test-client-id"
    );

    assert!(
        authorization_url
            .query_pairs()
            .any(|(key, _)| key == "state")
    );
}

#[actix_web::test]
async fn sign_in_social_redirects_to_provider_by_default() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let (app, _) = init_app!(oauth.create_context().await);

    // ----- Send social sign-in request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/social"))
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://auth.example.com/after-login"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        response
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("/authorize?")
    );

    let cookies = response_cookies(&response);
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("authr_oauth_"))
    );
}

#[actix_web::test]
async fn sign_in_social_rejects_external_callback_url() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let (app, _) = init_app!(oauth.create_context().await);

    // ----- Send social sign-in request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/social"))
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://evil.example.org"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["error"], "Invalid callback URL");
}

#[actix_web::test]
async fn sign_in_social_rejects_unknown_provider() {
    // ----- Setup
    init_tracing();
    let (app, _) = init_app!(create_context().await);

    // ----- Send social sign-in request
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/social"))
        .set_json(json!({
            "provider": "unknown",
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["error"], "OAuth provider not found");
}

// -------------------- OAuth callback --------------------

#[actix_web::test]
async fn oauth_callback_completes_sign_in_and_clears_binding_cookie() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let (app, ctx) = init_app!(oauth.create_context().await);

    // ----- Start social sign-in
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/social"))
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://auth.example.com/after-login",
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    let cookies = response_cookies(&response);
    let binding_cookie = find_cookie(&cookies, "authr_oauth_");
    let binding_cookie_pair = cookie_pair(binding_cookie).to_owned();

    let body: Value = actix_test::read_body_json(response).await;
    let authorization_url = Url::parse(body["url"].as_str().unwrap()).unwrap();

    let state = authorization_url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();

    // ----- Complete OAuth callback
    let callback_uri =
        format!("{AUTH_BASE_PATH}/callback/test?code=test-authorization-code&state={state}");

    let request = unauthenticated_request()
        .uri(&callback_uri)
        .method(actix_web::http::Method::GET)
        .insert_header((header::COOKIE, binding_cookie_pair))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify redirect and cookies
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "https://auth.example.com/after-login"
    );

    let cookies = response_cookies(&response);

    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("authr_session="))
    );

    assert!(has_removal_cookie(
        &cookies,
        &format!("authr_oauth_{state}")
    ));

    // ----- Verify user creation
    let user = ctx
        .store()
        .find_user_by_email("user@example.com")
        .await
        .unwrap();

    assert!(user.is_some());

    // ----- Verify OAuth requests
    oauth.assert_token_requested().await;
    oauth.assert_user_info_requested().await;
}

#[actix_web::test]
async fn oauth_callback_returns_provider_error_and_clears_binding_cookie() {
    // ----- Setup
    init_tracing();
    let oauth = MockOAuth::new().await;
    let (app, _) = init_app!(oauth.create_context().await);

    // ----- Start social sign-in
    let request = unauthenticated_post_request()
        .uri(&format!("{AUTH_BASE_PATH}/sign-in/social"))
        .set_json(json!({
            "provider": "test",
            "callbackURL": "https://auth.example.com/after-login",
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    let cookies = response_cookies(&response);
    let binding_cookie = cookie_pair(find_cookie(&cookies, "authr_oauth_")).to_owned();

    let body: Value = actix_test::read_body_json(response).await;
    let authorization_url = Url::parse(body["url"].as_str().unwrap()).unwrap();

    let state = authorization_url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();

    // ----- Send provider error callback
    let callback_uri = format!(
        "{AUTH_BASE_PATH}/callback/test?error=access_denied&error_description=User%20cancelled&state={state}"
    );

    let request = unauthenticated_request()
        .uri(&callback_uri)
        .method(actix_web::http::Method::GET)
        .insert_header((header::COOKIE, binding_cookie))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // ----- Verify binding cookie removal
    let cookies = response_cookies(&response);
    assert!(has_removal_cookie(
        &cookies,
        &format!("authr_oauth_{state}")
    ));

    // ----- Verify response body
    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["error"], "access_denied");
    assert_eq!(body["errorDescription"], "User cancelled");
}

// -------------------- Sign out --------------------

#[actix_web::test]
async fn sign_out_clears_session_cookie_and_returns_success() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);

    // ----- Create user session
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send sign-out request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/sign-out"))
        .set_json(json!({}))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Verify cookie removal
    let cookies = response_cookies(&response);
    assert!(has_removal_cookie(&cookies, "authr_session"));

    // ----- Verify response body
    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["success"], true);

    // ----- Verify session consumption
    let session = ctx.store().find_session_by_token(&token).await.unwrap();

    assert!(session.is_none());
}

#[actix_web::test]
async fn sign_out_can_return_provider_logout_url_without_redirecting() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);

    // ----- Create user session
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send sign-out request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/sign-out"))
        .set_json(json!({
            "disableRedirect": true
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::OK);

    // ----- Verify cookie removal
    let cookies = response_cookies(&response);
    assert!(has_removal_cookie(&cookies, "authr_session"));

    // ----- Verify response body
    let body: Value = actix_test::read_body_json(response).await;
    assert!(body["url"].is_null());
}

#[actix_web::test]
async fn sign_out_redirects_to_callback_url_when_no_provider_logout_url_exists() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);

    // ----- Create user session
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send sign-out request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/sign-out"))
        .set_json(json!({
            "callbackURL": "https://auth.example.com/signed-out"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify redirect
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "https://auth.example.com/signed-out"
    );

    // ----- Verify cookie removal
    let cookies = response_cookies(&response);
    assert!(has_removal_cookie(&cookies, "authr_session"));
}

#[actix_web::test]
async fn sign_out_rejects_external_callback_url_without_consuming_session() {
    // ----- Setup
    init_tracing();
    let (app, ctx) = init_app!(create_context().await);

    // ----- Create user session
    let (_, token) = create_user_with_session(ctx.get_ref(), "user@example.com").await;

    // ----- Send sign-out request
    let request = post_auth_request(&token)
        .uri(&format!("{AUTH_BASE_PATH}/sign-out"))
        .set_json(json!({
            "callbackURL": "https://evil.example.org"
        }))
        .to_request();

    let response = actix_test::call_service(&app, request).await;

    // ----- Verify response
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body: Value = actix_test::read_body_json(response).await;
    assert_eq!(body["error"], "Invalid callback URL");

    // ----- Verify session was not consumed
    let session = ctx.store().find_session_by_token(&token).await.unwrap();

    assert!(session.is_some());
}
