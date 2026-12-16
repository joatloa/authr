mod callback;
mod sign_in_email;
mod sign_in_social;
mod sign_out;
mod sign_up_email;

pub use callback::request_oauth_callback;
pub use sign_in_email::request_sign_in_email;
pub use sign_in_social::request_sign_in_social;
pub use sign_out::request_sign_out;
pub use sign_up_email::request_sign_up_email;

// -------------------- Fixtures --------------------
use std::sync::Arc;

use authr_plugins::auth::{
    AuthPluginConfig,
    config::{EmailVerificationConfig, EmailVerificationSender},
};
use chrono::Duration;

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
