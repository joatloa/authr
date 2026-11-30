#![allow(unused)]

pub mod integrations;
pub mod log;
pub mod oauth;
pub mod oidc;

use std::sync::Arc;

use authr_core::{config::AuthrConfig, context::AuthrContext};
use authr_database::redb::RedbDatabase;
use authr_operations::auth::{
    MetadataConfig,
    email::{SignInEmailInput, SignUpInput},
};

pub async fn create_database() -> RedbDatabase {
    RedbDatabase::new().unwrap()
}

pub async fn create_context() -> AuthrContext<RedbDatabase> {
    create_context_with(
        create_database().await,
        AuthrConfig::new(
            "Authr Tests",
            "https://auth.example.com",
            "a-secure-test-secret-with-at-least-32-bytes",
        ),
    )
    .await
}

pub async fn create_context_with(
    database: RedbDatabase,
    config: AuthrConfig,
) -> AuthrContext<RedbDatabase> {
    AuthrContext::new(Arc::new(database), config).await.unwrap()
}

// -------------------- Shared Test Inputs --------------------

pub const REQUEST_ORIGIN: &str = "https://app.example.com";
pub const TEST_PASSWORD: &str = "password123";

pub fn metadata_config() -> MetadataConfig {
    MetadataConfig {
        ip_address: None,
        user_agent: None,
    }
}

pub fn sign_up_input(email: &str, password: &str) -> SignUpInput {
    SignUpInput {
        email: email.to_owned(),
        password: password.to_owned(),
        name: "Test User".to_owned(),
        image: None,
        remember_me: false,
        callback_url: None,
    }
}

pub fn sign_in_input(email: &str, password: &str) -> SignInEmailInput {
    SignInEmailInput {
        email: email.to_owned(),
        password: password.to_owned(),
        remember_me: false,
        callback_url: None,
    }
}
