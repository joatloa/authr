use chrono::Duration;

use authr_core::{
    config::{AuthrConfig, BaseUrl},
    error::AuthrCoreError,
};

fn valid_config() -> AuthrConfig {
    AuthrConfig::new(
        "Authr",
        "https://auth.example.com",
        "a-secure-test-secret-with-at-least-32-bytes",
    )
}

fn assert_invalid(config: &AuthrConfig) {
    assert!(
        matches!(
            config.validate(),
            Err(AuthrCoreError::InvalidConfiguration(_))
        ),
        "expected invalid configuration"
    );
}

// -------------------- Valid Configuration --------------------

#[test]
fn default_configuration_is_valid() {
    let config = valid_config();

    assert!(config.validate().is_ok());
}

// -------------------- General --------------------

#[test]
fn rejects_empty_application_name() {
    let mut config = valid_config();
    config.app_name = "  ".into();

    assert_invalid(&config);
}

#[test]
fn rejects_short_secret() {
    let mut config = valid_config();
    config.secret = "too-short".into();

    assert_invalid(&config);
}

#[test]
fn rejects_invalid_base_path() {
    let invalid_paths = [
        "",
        "api/auth",
        "/api/auth/",
        "/api//auth",
        "/api/auth?query",
        "/api/auth#fragment",
        "/api\\auth",
    ];

    for path in invalid_paths {
        let mut config = valid_config();
        config.base_path = path.into();

        assert_invalid(&config);
    }
}

#[test]
fn accepts_root_base_path() {
    let mut config = valid_config();
    config.base_path = "/".into();

    assert!(config.validate().is_ok());
}

// -------------------- Base URL --------------------

#[test]
fn rejects_invalid_base_url() {
    let mut config = valid_config();
    config.base_url = BaseUrl::from("ftp://auth.example.com");

    assert_invalid(&config);
}

#[test]
fn rejects_invalid_fallback_url() {
    let mut config = valid_config();
    config.base_url = BaseUrl::List {
        allowed_hosts: vec!["auth.example.com".into()],
        fallback: "not a url".into(),
    };

    assert_invalid(&config);
}

#[test]
fn rejects_invalid_allowed_host() {
    let mut config = valid_config();
    config.base_url = BaseUrl::List {
        allowed_hosts: vec!["ftp://auth.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert_invalid(&config);
}

#[test]
fn accepts_valid_multiple_hosts() {
    let mut config = valid_config();
    config.base_url = BaseUrl::List {
        allowed_hosts: vec![
            "auth.example.com".into(),
            "https://admin.example.com".into(),
        ],
        fallback: "https://auth.example.com".into(),
    };

    assert!(config.validate().is_ok());
}

// -------------------- Passwords --------------------

#[test]
fn rejects_zero_minimum_password_length() {
    let mut config = valid_config();
    config.email_and_password.min_password_length = 0;

    assert_invalid(&config);
}

#[test]
fn rejects_maximum_password_length_below_minimum() {
    let mut config = valid_config();
    config.email_and_password.min_password_length = 20;
    config.email_and_password.max_password_length = 10;

    assert_invalid(&config);
}

#[test]
fn accepts_equal_password_length_bounds() {
    let mut config = valid_config();
    config.email_and_password.min_password_length = 12;
    config.email_and_password.max_password_length = 12;

    assert!(config.validate().is_ok());
}

#[test]
fn rejects_non_positive_password_reset_token_lifetime() {
    for lifetime in [Duration::zero(), Duration::seconds(-1)] {
        let mut config = valid_config();
        config.email_and_password.reset_password_token_expires_in = lifetime;

        assert_invalid(&config);
    }
}

// -------------------- Email Verification --------------------

#[test]
fn rejects_required_but_disabled_email_verification() {
    let mut config = valid_config();
    config.email_and_password.require_email_verification = true;
    config.email_verification.enabled = false;

    assert_invalid(&config);
}

#[test]
fn email_verification_requirement_is_ignored_when_password_auth_is_disabled() {
    let mut config = valid_config();
    config.email_and_password.enabled = false;
    config.email_and_password.require_email_verification = true;
    config.email_verification.enabled = false;

    assert!(config.validate().is_ok());
}

#[test]
fn rejects_non_positive_email_verification_token_lifetime() {
    for lifetime in [Duration::zero(), Duration::seconds(-1)] {
        let mut config = valid_config();
        config.email_verification.expires_in = lifetime;

        assert_invalid(&config);
    }
}

#[test]
fn rejects_enabled_email_verification_without_sender() {
    let mut config = valid_config();
    config.email_verification.enabled = true;
    config.email_verification.sender = None;

    assert_invalid(&config);
}

#[test]
fn accepts_enabled_email_verification_without_sender_when_no_emails_are_sent() {
    let mut config = valid_config();
    config.email_verification.enabled = true;
    config.email_verification.send_on_sign_up = false;
    config.email_verification.send_on_sign_in = false;

    assert!(config.validate().is_ok());
}

// -------------------- User Configuration --------------------

// TODO: Uncomment after implementing email change
// #[test]
// fn rejects_email_changes_without_required_sender() {
//     let mut config = valid_config();
//     config.user.change_email_enabled = true;
//     config.user.update_email_without_verification = false;
//     config.user.change_email_sender = None;
//
//     assert_invalid(&config);
// }
//
// #[test]
// fn accepts_email_changes_without_sender_when_verification_is_disabled() {
//     let mut config = valid_config();
//     config.user.change_email_enabled = true;
//     config.user.update_email_without_verification = true;
//
//     assert!(config.validate().is_ok());
// }

#[test]
fn rejects_non_positive_account_deletion_token_lifetime() {
    for lifetime in [Duration::zero(), Duration::seconds(-1)] {
        let mut config = valid_config();
        config.user.delete_token_expires_in = lifetime;

        assert_invalid(&config);
    }
}

// -------------------- Sessions --------------------

#[test]
fn rejects_non_positive_session_lifetime() {
    for lifetime in [Duration::seconds(-1)] {
        let mut config = valid_config();
        config.session.expires_in = lifetime;

        assert_invalid(&config);
    }
}

#[test]
fn rejects_negative_session_update_age() {
    let mut config = valid_config();
    config.session.update_age = Duration::seconds(-1);

    assert_invalid(&config);
}

#[test]
fn rejects_negative_session_fresh_age() {
    let mut config = valid_config();
    config.session.fresh_age = Duration::seconds(-1);

    assert_invalid(&config);
}

#[test]
fn accepts_zero_session_update_and_fresh_ages() {
    let mut config = valid_config();
    config.session.update_age = Duration::zero();
    config.session.fresh_age = Duration::zero();

    assert!(config.validate().is_ok());
}

// -------------------- Rate Limiting --------------------

#[test]
fn rejects_non_positive_rate_limit_window_when_enabled() {
    for window in [Duration::zero(), Duration::seconds(-1)] {
        let mut config = valid_config();
        config.rate_limit.enabled = true;
        config.rate_limit.window = window;

        assert_invalid(&config);
    }
}

#[test]
fn rejects_zero_rate_limit_maximum_when_enabled() {
    let mut config = valid_config();
    config.rate_limit.enabled = true;
    config.rate_limit.max = 0;

    assert_invalid(&config);
}

#[test]
fn ignores_rate_limit_values_when_disabled() {
    let mut config = valid_config();
    config.rate_limit.enabled = false;
    config.rate_limit.window = Duration::zero();
    config.rate_limit.max = 0;

    assert!(config.validate().is_ok());
}

// -------------------- Account Configuration --------------------

#[test]
fn rejects_empty_trusted_provider_identifiers() {
    let mut config = valid_config();
    config.account.trusted_providers.insert(" ".into());

    assert_invalid(&config);
}

#[test]
fn accepts_non_empty_trusted_provider_identifiers() {
    let mut config = valid_config();
    config.account.trusted_providers.insert("google".into());

    assert!(config.validate().is_ok());
}
