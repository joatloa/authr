use std::sync::Arc;

use chrono::{Duration, Utc};

use authr_core::error::AuthrCoreError;
use authr_operations::password::{
    ChangePasswordInput, RequestPasswordResetInput, ResetPasswordInput, SetPasswordInput,
    VERIFICATION_PREFIX_RESET_PASSWORD, ValidatePasswordResetTokenInput, VerifyPasswordInput,
    change_password, request_password_reset, reset_password, set_password,
    validate_password_reset_token, verify_password,
};

mod common;
use common::create_context;

use crate::common::{
    REQUEST_ORIGIN, TEST_EMAIL, TEST_PASSWORD, create_context_with_password_reset_sender,
    create_user_with_credential, create_user_without_credential, create_verification,
    integrations::MockPasswordResetSender, log::init_tracing,
};

// -------------------- Verify password --------------------

#[tokio::test]
async fn verify_password_accepts_valid_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Verify password
    let result = verify_password(
        &ctx,
        VerifyPasswordInput {
            user_id: user.id.to_string(),
            password: TEST_PASSWORD.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());
}

#[tokio::test]
async fn verify_password_rejects_incorrect_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Verify password
    let result = verify_password(
        &ctx,
        VerifyPasswordInput {
            user_id: user.id.to_string(),
            password: "incorrect-password".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn verify_password_rejects_unknown_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Verify password
    let result = verify_password(
        &ctx,
        VerifyPasswordInput {
            user_id: uuid::Uuid::new_v4().to_string(),
            password: TEST_PASSWORD.to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCredentials)));
}

// -------------------- Change password --------------------

#[tokio::test]
async fn change_password_updates_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change password
    let new_password = "new-password123".to_string();

    change_password(
        &ctx,
        ChangePasswordInput {
            user_id: user.id.to_string(),
            current_password: TEST_PASSWORD.to_string(),
            new_password: new_password.clone(),
            revoke_other_sessions: false,
            current_session_id: String::new(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(
        verify_password(
            &ctx,
            VerifyPasswordInput {
                user_id: user.id.to_string(),
                password: new_password,
            },
        )
        .await
        .is_ok()
    );

    assert!(matches!(
        verify_password(
            &ctx,
            VerifyPasswordInput {
                user_id: user.id.to_string(),
                password: TEST_PASSWORD.to_string(),
            },
        )
        .await,
        Err(AuthrCoreError::InvalidPassword)
    ));
}

#[tokio::test]
async fn change_password_rejects_incorrect_current_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change password
    let result = change_password(
        &ctx,
        ChangePasswordInput {
            user_id: user.id.to_string(),
            current_password: "incorrect-password".to_string(),
            new_password: "new-password123".to_string(),
            revoke_other_sessions: false,
            current_session_id: String::new(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn change_password_rejects_invalid_new_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change password
    let result = change_password(
        &ctx,
        ChangePasswordInput {
            user_id: user.id.to_string(),
            current_password: TEST_PASSWORD.to_string(),
            new_password: "short".to_string(),
            revoke_other_sessions: false,
            current_session_id: String::new(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

#[tokio::test]
async fn change_password_rejects_user_without_credential_account() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change password
    let result = change_password(
        &ctx,
        ChangePasswordInput {
            user_id: user.id.to_string(),
            current_password: TEST_PASSWORD.to_string(),
            new_password: "new-password123".to_string(),
            revoke_other_sessions: false,
            current_session_id: String::new(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::CredentialAccountNotFound)
    ));
}

// -------------------- Set password --------------------

#[tokio::test]
async fn set_password_creates_credential_account() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _) = create_user_without_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Set password
    set_password(
        &ctx,
        SetPasswordInput {
            user_id: user.id.to_string(),
            new_password: TEST_PASSWORD.to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(
        verify_password(
            &ctx,
            VerifyPasswordInput {
                user_id: user.id.to_string(),
                password: TEST_PASSWORD.to_string(),
            },
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn set_password_rejects_when_credential_account_already_exists() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Set password
    let result = set_password(
        &ctx,
        SetPasswordInput {
            user_id: user.id.to_string(),
            new_password: "another-password123".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::PasswordAlreadySet)));
}

#[tokio::test]
async fn set_password_rejects_invalid_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Set password
    let result = set_password(
        &ctx,
        SetPasswordInput {
            user_id: user.id.to_string(),
            new_password: "short".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

// -------------------- Request password reset --------------------

#[tokio::test]
async fn request_password_reset_sends_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let ctx = create_context_with_password_reset_sender(Some(sender.clone())).await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request password reset
    request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: " USER@example.com ".to_owned(),
            redirect_to: Some("/reset-password?source=email#form".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await
    .unwrap();

    // ----- Verify email
    let sent = sender.sent().expect("reset email should be sent");

    assert_eq!(sent.user.id, user.id);

    let url = url::Url::parse(&sent.url).unwrap();
    assert_eq!(url.origin().ascii_serialization(), REQUEST_ORIGIN);
    assert_eq!(
        url.path(),
        "/api/auth/reset-password/".to_owned() + &sent.token
    );

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query.get("callbackURL").map(String::as_str),
        Some((REQUEST_ORIGIN.to_owned() + "/reset-password?source=email#form").as_str())
    );
}

#[tokio::test]
async fn request_password_reset_omits_missing_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let ctx = create_context_with_password_reset_sender(Some(sender.clone())).await;

    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request password reset
    request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: TEST_EMAIL.to_owned(),
            redirect_to: None,
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await
    .unwrap();

    // ----- Verify email
    let sent = sender.sent().expect("reset email should be sent");
    let url = url::Url::parse(&sent.url).unwrap();
    assert!(url.query_pairs().all(|(key, _)| key != "callbackURL"));
}

#[tokio::test]
async fn request_password_reset_rejects_disallowed_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let ctx = create_context_with_password_reset_sender(Some(sender.clone())).await;

    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request password reset
    let result = request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: TEST_EMAIL.to_owned(),
            redirect_to: Some("https://attacker.example.net/reset".to_owned()),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn request_password_reset_rejects_invalid_request_origin() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let ctx = create_context_with_password_reset_sender(Some(sender.clone())).await;

    // ----- Request password reset
    let result = request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: TEST_EMAIL.to_owned(),
            redirect_to: None,
            request_origin: "not a URL".to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidRequestOrigin)));
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn request_password_reset_cleans_up_after_delivery_failure() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::failing());
    let ctx = create_context_with_password_reset_sender(Some(sender.clone())).await;

    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request password reset
    let result = request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: TEST_EMAIL.to_owned(),
            redirect_to: None,
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::PasswordResetDeliveryFailed(_))
    ));

    let sent = sender.sent().expect("delivery attempt should be recorded");

    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{}", sent.token);
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn request_password_reset_requires_sender() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_password_reset_sender(None).await;

    // ----- Request password reset
    let result = request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: TEST_EMAIL.to_owned(),
            redirect_to: None,
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::PasswordResetSenderMissing)
    ));
}

#[tokio::test]
async fn request_password_reset_rejects_invalid_email() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let ctx = create_context_with_password_reset_sender(Some(sender.clone())).await;

    // ----- Request password reset
    let result = request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: "not-an-email".to_owned(),
            redirect_to: None,
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidEmail)));
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn request_password_reset_rejects_when_feature_is_disabled() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockPasswordResetSender::new());
    let mut config = authr_core::config::AuthrConfig::new(
        "Authr Tests",
        crate::common::base_url(),
        crate::common::SECRET,
    );
    config.authentication.password_reset.enabled = false;
    config.authentication.password_reset.sender = Some(sender.clone());
    let ctx =
        crate::common::create_context_with(crate::common::create_database().await, config).await;

    // ----- Request password reset
    let result = request_password_reset(
        &ctx,
        RequestPasswordResetInput {
            email: TEST_EMAIL.to_owned(),
            redirect_to: None,
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::FeatureDisabled(_))));
    assert!(sender.sent().is_none());
}

// -------------------- Validate password reset token --------------------

#[tokio::test]
async fn validate_password_reset_token_accepts_valid_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = "valid-token";
    create_verification(
        &ctx,
        VERIFICATION_PREFIX_RESET_PASSWORD,
        token,
        user.id.into(),
        Utc::now() + Duration::hours(1),
    )
    .await;

    // ----- Validate token
    let result = validate_password_reset_token(
        &ctx,
        ValidatePasswordResetTokenInput {
            token: token.to_string(),
            callback_url: "/reset?source=email#form".to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.valid);

    assert_eq!(
        result.redirect_url.origin().ascii_serialization(),
        REQUEST_ORIGIN
    );
    assert_eq!(result.redirect_url.path(), "/reset");
    assert_eq!(result.redirect_url.fragment(), Some("form"));
    assert_eq!(
        result
            .redirect_url
            .query_pairs()
            .find(|(key, _)| key == "source")
            .unwrap()
            .1,
        "email"
    );
    assert_eq!(
        result
            .redirect_url
            .query_pairs()
            .find(|(key, _)| key == "token")
            .unwrap()
            .1,
        token
    );

    // ----- Verify token remains available until password reset
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn validate_password_reset_token_rejects_expired_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = "expired-token";
    create_verification(
        &ctx,
        VERIFICATION_PREFIX_RESET_PASSWORD,
        token,
        user.id.into(),
        Utc::now() - Duration::minutes(1),
    )
    .await;

    // ----- Validate token
    let result = validate_password_reset_token(
        &ctx,
        ValidatePasswordResetTokenInput {
            token: token.to_string(),
            callback_url: "https://auth.example.com/reset".to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(!result.valid);
    assert_eq!(
        result
            .redirect_url
            .query_pairs()
            .find(|(key, _)| key == "error")
            .unwrap()
            .1,
        "INVALID_TOKEN"
    );
}

#[tokio::test]
async fn validate_password_reset_token_rejects_disallowed_callback() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Validate token
    let result = validate_password_reset_token(
        &ctx,
        ValidatePasswordResetTokenInput {
            token: "any-token".to_string(),
            callback_url: "https://untrusted.example.com/reset".to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

#[tokio::test]
async fn validate_password_reset_token_rejects_malformed_request_origin() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Validate token
    let result = validate_password_reset_token(
        &ctx,
        ValidatePasswordResetTokenInput {
            token: "any-token".to_owned(),
            callback_url: "/reset-password".to_owned(),
            request_origin: "not a URL".to_owned(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidRequestOrigin)));
}

// -------------------- Reset password --------------------

#[tokio::test]
async fn reset_password_updates_password_and_consumes_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = "valid-token";
    create_verification(
        &ctx,
        VERIFICATION_PREFIX_RESET_PASSWORD,
        token,
        user.id.into(),
        Utc::now() + Duration::hours(1),
    )
    .await;

    // ----- Reset password
    reset_password(
        &ctx,
        ResetPasswordInput {
            token: token.to_string(),
            new_password: "new-password123".to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify password
    assert!(
        verify_password(
            &ctx,
            VerifyPasswordInput {
                user_id: user.id.to_string(),
                password: "new-password123".to_string(),
            },
        )
        .await
        .is_ok()
    );

    // ----- Verify token consumption
    let identifier = format!("{VERIFICATION_PREFIX_RESET_PASSWORD}{token}");
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn reset_password_rejects_invalid_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Reset password
    let result = reset_password(
        &ctx,
        ResetPasswordInput {
            token: "unknown-token".to_string(),
            new_password: "new-password123".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn reset_password_rejects_expired_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = "expired-token";
    create_verification(
        &ctx,
        VERIFICATION_PREFIX_RESET_PASSWORD,
        token,
        user.id.into(),
        Utc::now() - Duration::minutes(1),
    )
    .await;

    // ----- Reset password
    let result = reset_password(
        &ctx,
        ResetPasswordInput {
            token: token.to_string(),
            new_password: "new-password123".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn reset_password_rejects_invalid_new_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = "valid-token";
    create_verification(
        &ctx,
        VERIFICATION_PREFIX_RESET_PASSWORD,
        token,
        user.id.into(),
        Utc::now() + Duration::hours(1),
    )
    .await;

    // ----- Reset password
    let result = reset_password(
        &ctx,
        ResetPasswordInput {
            token: token.to_string(),
            new_password: "short".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}
