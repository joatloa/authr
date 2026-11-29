#![allow(unused)]

pub mod oauth;
pub mod oidc;

use std::sync::Arc;

use authr_core::{config::AuthrConfig, context::AuthrContext};
use authr_database::redb::RedbDatabase;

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
