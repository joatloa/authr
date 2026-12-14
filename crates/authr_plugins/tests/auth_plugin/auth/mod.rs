mod sign_in_email;
mod sign_in_social;
mod sign_out;
mod sign_up_email;
mod callback;

pub use callback::CALLBACK_PATH;
pub use sign_in_email::{SIGN_IN_EMAIL_PATH, sign_in_email};
pub use sign_in_social::{SIGN_IN_SOCIAL_PATH, sign_in_social};
pub use sign_out::{SIGN_OUT_PATH, sign_out};
pub use sign_up_email::{SIGN_UP_PATH, sign_up_email};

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
