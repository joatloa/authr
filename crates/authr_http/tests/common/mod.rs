#![allow(unused)]

pub mod integrations;
pub mod log;
pub mod oauth;

use std::sync::Arc;

use actix_web::http::{Method, header};
use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

use authr_common::types::{Account, Session, User, Verification};
use authr_core::{
    config::{
        AuthrConfig, BaseUrl, ChangeEmailSender, DeleteAccountVerificationSender,
        EmailVerificationSender, PasswordResetSender,
    },
    context::AuthrContext,
};
use authr_database::redb::RedbDatabase;
use authr_http::cookies::SESSION_COOKIE_NAME;

use crate::common::integrations::{MockChangeEmailSender, MockEmailVerificationSender};

// -------------------- Constants --------------------

pub const AUTH_ORIGIN: &str = "https://auth.example.com";
pub const AUTH_HOST: &str = "auth.example.com";

pub const REQUEST_ORIGIN: &str = "https://app.example.com";
pub const REQUEST_HOST: &str = "app.example.com";

pub const AUTH_BASE_PATH: &str = "/api/auth";

pub const TEST_PASSWORD: &str = "password123";
pub const TEST_EMAIL: &str = "test@example.com";

pub const SECRET: &str = "a-secure-test-secret-with-at-least-32-bytes";
const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";

// -------------------- Context --------------------

fn base_url() -> BaseUrl {
    BaseUrl::List {
        allowed_hosts: vec![
            "https://auth.example.com".to_owned(),
            "https://app.example.com".to_owned(),
        ],
        fallback: "https://auth.example.com".to_owned(),
    }
}

pub async fn create_database() -> RedbDatabase {
    RedbDatabase::new().unwrap()
}

pub async fn create_context() -> AuthrContext<RedbDatabase> {
    create_context_with(
        create_database().await,
        AuthrConfig::new("Authr Tests", base_url(), SECRET),
    )
    .await
}

pub async fn create_context_with(
    database: RedbDatabase,
    config: AuthrConfig,
) -> AuthrContext<RedbDatabase> {
    AuthrContext::new(Arc::new(database), config).await.unwrap()
}

pub async fn create_context_with_deletion() -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.security.delete_user.enabled = true;

    create_context_with(create_database().await, config).await
}

pub async fn create_context_with_deletion_and_session_fresh_age(
    fresh_age: Duration,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.security.delete_user.enabled = true;
    config.security.session.fresh_age = fresh_age;

    create_context_with(create_database().await, config).await
}

pub async fn create_context_with_deletion_sender(
    sender: Arc<dyn DeleteAccountVerificationSender>,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.security.delete_user.enabled = true;
    config.security.delete_user.sender = Some(sender);

    create_context_with(create_database().await, config).await
}

pub async fn create_context_with_password_reset(
    sender: Arc<dyn PasswordResetSender>,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.authentication.password_reset.enabled = true;
    config.authentication.password_reset.sender = Some(sender);

    create_context_with(create_database().await, config).await
}

pub async fn create_context_with_verification(
    sender: Option<Arc<dyn EmailVerificationSender>>,
    auto_sign_in: bool,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.authentication.email_verification.enabled = true;
    config.authentication.email_verification.send_on_sign_up = false;
    config.authentication.email_verification.send_on_sign_in = false;
    config.authentication.email_verification.auto_sign_in = auto_sign_in;
    config.authentication.email_verification.sender = sender;

    create_context_with(create_database().await, config).await
}

pub async fn create_context_with_email_change(
    email_sender: Arc<MockEmailVerificationSender>,
    change_sender: Arc<MockChangeEmailSender>,
    auto_sign_in: bool,
    update_without_verification: bool,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.authentication.email_verification.enabled = true;
    config.authentication.email_verification.send_on_sign_up = false;
    config.authentication.email_verification.send_on_sign_in = false;
    config.authentication.email_verification.auto_sign_in = auto_sign_in;
    config.authentication.email_verification.sender =
        Some(email_sender as Arc<dyn EmailVerificationSender>);

    config.authentication.email_change.enabled = true;
    config
        .authentication
        .email_change
        .update_without_verification = update_without_verification;
    config.authentication.email_change.sender = Some(change_sender as Arc<dyn ChangeEmailSender>);

    create_context_with(create_database().await, config).await
}

// -------------------- Actix --------------------

#[macro_export]
macro_rules! init_app {
    ($context:expr) => {{
        let ctx = actix_web::web::Data::new($context);
        let limiter = authr_http::middleware::rate_limit::RateLimiter::new(
            ctx.config().security.rate_limit.clone(),
            ctx.config().base_path.clone(),
        );

        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(ctx.clone())
                .app_data(actix_web::web::Data::new(limiter))
                .service(
                    actix_web::web::scope($crate::common::AUTH_BASE_PATH).configure(
                        authr_http::router::config::<authr_database::redb::RedbDatabase>,
                    ),
                ),
        )
        .await;

        (app, ctx)
    }};
}

pub fn auth_request(token: &str) -> actix_web::test::TestRequest {
    actix_web::test::TestRequest::default()
        .insert_header((header::HOST, AUTH_HOST))
        .insert_header((header::ORIGIN, REQUEST_ORIGIN))
        .insert_header((header::COOKIE, format!("{SESSION_COOKIE_NAME}={token}")))
}

pub fn unauthenticated_request() -> actix_web::test::TestRequest {
    actix_web::test::TestRequest::default()
        .insert_header((header::HOST, AUTH_HOST))
        .insert_header((header::ORIGIN, REQUEST_ORIGIN))
}

pub fn post_auth_request(token: &str) -> actix_web::test::TestRequest {
    auth_request(token).method(Method::POST)
}

pub fn unauthenticated_post_request() -> actix_web::test::TestRequest {
    unauthenticated_request().method(Method::POST)
}

// -------------------- Store --------------------

pub async fn create_user(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
    email_verified: bool,
) -> User {
    let user = User::new(
        "Test User".to_owned(),
        email.to_owned(),
        email_verified,
        None,
    );

    ctx.store().create_user(user.clone()).await.unwrap();

    user
}

pub async fn create_session_for_user_id(
    ctx: &AuthrContext<RedbDatabase>,
    user_id: Uuid,
) -> Session {
    let session = Session::new(user_id, None, None);

    ctx.store()
        .create_session(session, Duration::days(1))
        .await
        .unwrap()
}

pub async fn create_user_with_session(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
) -> (String, String) {
    let user = create_user(ctx, email, false).await;
    let session = create_session_for_user_id(ctx, user.id).await;

    (user.id.to_string(), session.token)
}

pub async fn create_user_with_password_and_session(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
    password: &str,
) -> (String, String) {
    let user = create_user(ctx, email, false).await;
    let password_hash = ctx.hash_password(password.to_owned()).await.unwrap();

    let account = Account::new_credential(user.id, password_hash);
    ctx.store().create_account(account).await.unwrap();

    let session = create_session_for_user_id(ctx, user.id).await;

    (user.id.to_string(), session.token)
}

pub async fn create_session_for_email(ctx: &AuthrContext<RedbDatabase>, email: &str) -> String {
    let user = ctx
        .store()
        .find_user_by_email(email)
        .await
        .unwrap()
        .expect("user should exist");

    create_session_for_user_id(ctx, user.id).await.token
}

pub async fn create_verification(
    ctx: &AuthrContext<RedbDatabase>,
    user_id: Uuid,
    token: &str,
    expires_at: chrono::DateTime<Utc>,
) {
    ctx.store()
        .create_verification(Verification::new(
            format!("{VERIFICATION_PREFIX_EMAIL}{token}"),
            user_id.to_string(),
            expires_at,
        ))
        .await
        .unwrap();
}

pub async fn create_social_account(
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
