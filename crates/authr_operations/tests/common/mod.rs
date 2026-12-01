#![allow(unused)]

pub mod fixtures;
pub mod integrations;
pub mod log;
pub mod oauth;
pub mod oidc;

use std::sync::Arc;

use chrono::{Duration, Utc};

use authr_common::types::{Account, Session, User, Verification};
use authr_core::{
    config::{
        AuthrConfig, BaseUrl, ChangeEmailSender, DeleteAccountVerificationSender,
        EmailVerificationSender, PasswordResetSender,
    },
    context::AuthrContext,
};
use authr_database::redb::RedbDatabase;
use authr_operations::{
    auth::email::{sign_in_email, sign_up},
    email::{VERIFICATION_PREFIX_EMAIL, VerifyEmailInput, verify_email},
    password::VERIFICATION_PREFIX_RESET_PASSWORD,
};

pub use fixtures::*;
use uuid::Uuid;

// -------------------- Constants --------------------

pub const AUTH_ORIGIN: &str = "https://auth.example.com";
pub const REQUEST_ORIGIN: &str = "https://app.example.com";

pub const TEST_PASSWORD: &str = "password123";
pub const TEST_EMAIL: &str = "user@example.com";
pub const TEST_NAME: &str = "Test User";
pub const TEST_IP_ADRESS: &str = "127.0.0.1";
pub const TEST_USER_AGENT: &str = "Authr Operations Tests";

pub const SECRET: &str = "a-secure-test-secret-with-at-least-32-bytes";

// -------------------- Context --------------------

pub fn base_url() -> BaseUrl {
    BaseUrl::List {
        allowed_hosts: vec![AUTH_ORIGIN.to_owned(), REQUEST_ORIGIN.to_owned()],
        fallback: AUTH_ORIGIN.to_owned(),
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

// ----- Feature Contexts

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
    email_sender: Option<Arc<dyn EmailVerificationSender>>,
    change_sender: Option<Arc<dyn ChangeEmailSender>>,
    update_without_verification: bool,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.authentication.email_verification.enabled = true;
    config.authentication.email_verification.send_on_sign_up = false;
    config.authentication.email_verification.send_on_sign_in = false;
    config.authentication.email_verification.sender = email_sender;
    config.authentication.email_change.enabled = true;
    config
        .authentication
        .email_change
        .update_without_verification = update_without_verification;
    config.authentication.email_change.sender = change_sender;

    create_context_with(create_database().await, config).await
}

pub async fn create_context_with_deletion() -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.security.delete_user.enabled = true;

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

pub async fn create_context_with_password_reset_sender(
    sender: Option<Arc<dyn PasswordResetSender>>,
) -> AuthrContext<RedbDatabase> {
    let mut config = AuthrConfig::new("Authr Tests", base_url(), SECRET);

    config.authentication.password_reset.enabled = true;
    config.authentication.password_reset.sender = sender;

    create_context_with(create_database().await, config).await
}

// -------------------- Operation Fixtures --------------------

// ---- User

pub async fn create_user_with_credential(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
    email_verified: bool,
) -> (User, Session, Account) {
    let result = sign_up(ctx, sign_up_input(email, TEST_PASSWORD), metadata_config())
        .await
        .unwrap();

    let session = result.session.expect("sign-up should create a session");

    if email_verified {
        let token = uuid::Uuid::new_v4().to_string();

        create_verification(
            ctx,
            VERIFICATION_PREFIX_EMAIL,
            &token,
            result.user.id.to_string(),
            Utc::now() + Duration::minutes(10),
        )
        .await;

        verify_email(
            ctx,
            VerifyEmailInput {
                token,
                request_origin: REQUEST_ORIGIN.to_owned(),
                callback_url: None,
                session_token: None,
            },
            metadata_config(),
        )
        .await
        .unwrap();
    }

    let user = ctx
        .store()
        .find_user_by_id(&result.user.id.to_string())
        .await
        .unwrap()
        .expect("user should exist");

    let account = ctx
        .store()
        .find_account_by_provider("credential", &user.id.to_string())
        .await
        .unwrap()
        .expect("credential account should exist");

    (user, session, account)
}

pub async fn create_user_without_credential(
    ctx: &AuthrContext<RedbDatabase>,
    email: &str,
    email_verified: bool,
) -> (User, Session) {
    let (user, session, account) = create_user_with_credential(ctx, email, email_verified).await;

    ctx.store()
        .delete_account_by_id(&account.id.to_string())
        .await
        .unwrap();

    (user, session)
}

// ---- Session

pub async fn create_additional_session(ctx: &AuthrContext<RedbDatabase>, email: &str) -> String {
    sign_in_email(ctx, sign_in_input(email, TEST_PASSWORD), metadata_config())
        .await
        .unwrap()
        .token
}
// ---- Account

pub async fn create_social_account(
    ctx: &AuthrContext<RedbDatabase>,
    user_id: Uuid,
    account_id: &str,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
    expires_at: Option<chrono::DateTime<Utc>>,
) -> Account {
    ctx.store()
        .create_account(Account::new_social(
            user_id,
            "test".to_owned(),
            account_id.to_owned(),
            access_token.map(str::to_owned),
            refresh_token.map(str::to_owned),
            expires_at,
            None,
            Some("profile email".to_owned()),
            None,
        ))
        .await
        .unwrap()
}

// ----- Verification Helpers

pub async fn create_verification(
    ctx: &AuthrContext<RedbDatabase>,
    identifier_prefix: &str,
    token: &str,
    value: String,
    expires_at: chrono::DateTime<Utc>,
) {
    ctx.store()
        .create_verification(Verification::new(
            format!("{identifier_prefix}{token}"),
            value,
            expires_at,
        ))
        .await
        .unwrap();
}
