use std::error::Error;

use authr_core::AuthrPool;
use authr_oauth::OAuthTransaction;
use authr_plugins::{
    auth::{
        database::operations::AuthDatabaseOperations,
        types::{Account, User, Verification},
    },
    common::SqlxPool,
};
use chrono::{Duration, Utc};

use crate::common::TEST_NAME;

// -------------------- Database --------------------

pub async fn seed_user(pool: &AuthrPool<SqlxPool>, email: &str) -> User {
    // ----- Setup
    let user = User::new(TEST_NAME.to_owned(), email.to_owned(), false, None);

    // ----- Execute
    pool.create_user_with_credential(user.clone(), "existing-password-hash".to_owned())
        .await
        .unwrap();

    user
}

pub async fn seed_oauth_transaction(
    pool: &AuthrPool<SqlxPool>,
    state: &str,
    binding: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let transaction = OAuthTransaction {
        provider_id: "test".to_owned(),
        code_verifier: "verifier".to_owned(),
        callback_url: None,
        nonce: None,
        link: None,
        browser_binding_hash: pool.hash_session_token(binding),
    };

    pool.create_verification(Verification::new(
        format!("oauth:{state}"),
        serde_json::to_string(&transaction)?,
        Utc::now() + Duration::minutes(5),
    ))
    .await?;

    Ok(())
}

pub async fn seed_oidc_account(
    pool: &AuthrPool<SqlxPool>,
    user: &User,
    provider_id: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    pool.create_account(Account::new_social(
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
