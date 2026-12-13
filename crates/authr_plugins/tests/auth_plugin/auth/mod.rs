mod sign_up;

// -------------------- Fixtures --------------------
use std::sync::Arc;

use authr_core::AuthrPool;
use authr_plugins::{
    auth::{
        AuthPluginConfig,
        config::{EmailVerificationConfig, EmailVerificationSender},
        database::operations::AuthDatabaseOperations,
        types::User,
    },
    common::SqlxPool,
};
use chrono::Duration;

use crate::common::TEST_NAME;

fn verification_config(
    sender: Option<Arc<dyn EmailVerificationSender>>,
    send_on_sign_up: bool,
) -> impl FnOnce(&mut AuthPluginConfig) {
    move |config| {
        config
            .authentication
            .email_and_password
            .require_email_verification = true;
        config.authentication.email_verification = EmailVerificationConfig {
            enabled: true,
            send_on_sign_up,
            send_on_sign_in: false,
            auto_sign_in: false,
            expires_in: Duration::hours(1),
            sender,
        };
    }
}

async fn seed_user(pool: &AuthrPool<SqlxPool>, email: &str) -> User {
    // ----- Setup
    let user = User::new(TEST_NAME.to_owned(), email.to_owned(), false, None);

    // ----- Execute
    pool.create_user_with_credential(user.clone(), "existing-password-hash".to_owned())
        .await
        .unwrap();

    user
}
