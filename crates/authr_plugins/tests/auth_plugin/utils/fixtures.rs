use std::error::Error;

use authr_core::AuthrStore;
use authr_oauth::OAuthTransaction;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        handlers::{
            auth::VERIFICATION_PREFIX_OAUTH, password::VERIFICATION_PREFIX_RESET_PASSWORD,
            user::VERIFICATION_PREFIX_DELETE_USER,
        },
        types::{Account, Session, User, Verification},
    },
    common::SqlxPool,
};
use chrono::{Duration, Utc};

use crate::common::{TEST_NAME, TEST_PASSWORD};

// -------------------- Database --------------------

// ----- Seed User/Account/Session

pub async fn seed_user(store: &AuthrStore<SqlxPool>, email: &str) -> User {
    store.create_user(User::new(
        TEST_NAME.to_owned(),
        email.to_owned(),
        false,
        None,
    ))
    .await
    .unwrap()
}

pub async fn seed_social_account(
    store: &AuthrStore<SqlxPool>,
    user: &User,
    provider_id: &str,
    account_id: &str,
) -> Account {
    let account = Account::new_social(
        user.id,
        provider_id.to_owned(),
        account_id.to_owned(),
        Some("test-access-token".to_owned()),
        Some("test-refres-token".to_owned()),
        None,
        None,
        None,
        None,
    );

    store.create_account(account).await.unwrap()
}

pub async fn seed_oidc_account(
    store: &AuthrStore<SqlxPool>,
    user: &User,
    provider_id: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    store.create_account(Account::new_social(
        user.id,
        provider_id.to_owned(),
        "provider-user".to_owned(),
        None,
        None,
        None,
        None,
        None,
        None,
    ))
    .await?;

    Ok(())
}

// Creates a credential account using the store's configured password hasher.
pub async fn seed_credential_account(store: &AuthrStore<SqlxPool>, user: &User) -> Account {
    let password_hash = store.hash_password(TEST_PASSWORD.to_string()).await.unwrap();

    let account_data = Account::new_credential(user.id, password_hash);

    store.create_account(account_data).await.unwrap()
}

pub async fn seed_session(store: &AuthrStore<SqlxPool>, user: &User) -> String {
    let session = Session::new(user.id, None, None);
    let token = session.token.clone();

    store.create_session(session, Duration::days(1))
        .await
        .unwrap();

    token
}

// ----- Seed verifications

/// Stores a deletion verification for the given user ID.
pub async fn seed_delete_user_verification(
    store: &AuthrStore<SqlxPool>,
    token: &str,
    value: &str,
    lifetime: Duration,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_DELETE_USER}{token}"),
        value.to_owned(),
        Utc::now() + lifetime,
    ))
    .await?;

    Ok(())
}

pub async fn seed_password_reset_token(
    store: &AuthrStore<SqlxPool>,
    token: &str,
    user_id: &str,
    lifetime: Duration,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}"),
        user_id.to_owned(),
        Utc::now() + lifetime,
    ))
    .await?;
    Ok(())
}

pub async fn seed_oauth_transaction(
    store: &AuthrStore<SqlxPool>,
    state: &str,
    binding: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: store.hash_session_token(binding)?,
    };

    store.create_verification(Verification::new(
        format!("{VERIFICATION_PREFIX_OAUTH}{state}"),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    Ok(())
}
