use chrono::{Duration, Utc};

use authr_common::types::{User, Verification};
use authr_core::error::AuthrCoreError;
use authr_operations::{
    auth::email::sign_up,
    password::{
        ChangePasswordInput, ResetPasswordInput, SetPasswordInput, ValidatePasswordResetTokenInput,
        VerifyPasswordInput, change_password, reset_password, set_password,
        validate_password_reset_token, verify_password,
    },
};

mod common;
use common::create_context;

use crate::common::{
    REQUEST_ORIGIN, TEST_PASSWORD, log::init_tracing, metadata_config, sign_up_input,
};

// -------------------- Constasnts --------------------

const RESET_PREFIX: &str = "reset-password:";

// -------------------- Helpers --------------------

async fn create_user_with_password<D: authr_core::database::AuthDatabase + 'static>(
    ctx: &authr_core::context::AuthrContext<D>,
    email: &str,
) -> String {
    let result = sign_up(
        ctx,
        sign_up_input(email, TEST_PASSWORD),
        metadata_config(),
        REQUEST_ORIGIN,
    )
    .await
    .unwrap();

    result.user.id.to_string()
}

async fn create_reset_token<D: authr_core::database::AuthDatabase + 'static>(
    ctx: &authr_core::context::AuthrContext<D>,
    user_id: &str,
    token: &str,
    expires_at: chrono::DateTime<Utc>,
) {
    ctx.store()
        .create_verification(Verification::new(
            format!("{RESET_PREFIX}{token}"),
            user_id.to_string(),
            expires_at,
        ))
        .await
        .unwrap();
}

// -------------------- Verify password --------------------

#[tokio::test]
async fn verify_password_accepts_valid_password() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Verify password
    let result = verify_password(
        &ctx,
        VerifyPasswordInput {
            user_id,
            password: "password123".to_string(),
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Verify password
    let result = verify_password(
        &ctx,
        VerifyPasswordInput {
            user_id,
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
            password: "password123".to_string(),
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Change password
    change_password(
        &ctx,
        ChangePasswordInput {
            user_id: user_id.clone(),
            current_password: "password123".to_string(),
            new_password: "new-password123".to_string(),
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
                user_id: user_id.clone(),
                password: "new-password123".to_string(),
            },
        )
        .await
        .is_ok()
    );

    assert!(matches!(
        verify_password(
            &ctx,
            VerifyPasswordInput {
                user_id,
                password: "password123".to_string(),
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Change password
    let result = change_password(
        &ctx,
        ChangePasswordInput {
            user_id,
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Change password
    let result = change_password(
        &ctx,
        ChangePasswordInput {
            user_id,
            current_password: "password123".to_string(),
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
    let user = User::new(
        "Test User".to_string(),
        "test@example.com".to_string(),
        false,
        None,
    );
    let user_id = user.id.to_string();

    ctx.store().create_user(user).await.unwrap();

    // ----- Change password
    let result = change_password(
        &ctx,
        ChangePasswordInput {
            user_id,
            current_password: "password123".to_string(),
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
    let user = User::new(
        "Test User".to_string(),
        "test@example.com".to_string(),
        false,
        None,
    );
    let user_id = user.id.to_string();

    ctx.store().create_user(user).await.unwrap();

    // ----- Set password
    set_password(
        &ctx,
        SetPasswordInput {
            user_id: user_id.clone(),
            new_password: "new-password123".to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(
        verify_password(
            &ctx,
            VerifyPasswordInput {
                user_id,
                password: "new-password123".to_string(),
            },
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn set_password_rejects_when_password_already_exists() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Set password
    let result = set_password(
        &ctx,
        SetPasswordInput {
            user_id,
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    // ----- Set password
    let result = set_password(
        &ctx,
        SetPasswordInput {
            user_id,
            new_password: "short".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}

// -------------------- Validate password reset token --------------------

#[tokio::test]
async fn validate_password_reset_token_accepts_valid_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    create_reset_token(
        &ctx,
        &user_id,
        "valid-token",
        Utc::now() + Duration::hours(1),
    )
    .await;

    // ----- Validate token
    let result = validate_password_reset_token(
        &ctx,
        ValidatePasswordResetTokenInput {
            token: "valid-token".to_string(),
            callback_url: "https://auth.example.com/reset".to_string(),
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.valid);
    assert_eq!(
        result
            .redirect_url
            .query_pairs()
            .find(|(key, _)| key == "token")
            .unwrap()
            .1,
        "valid-token"
    );
}

#[tokio::test]
async fn validate_password_reset_token_rejects_expired_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    create_reset_token(
        &ctx,
        &user_id,
        "expired-token",
        Utc::now() - Duration::minutes(1),
    )
    .await;

    // ----- Validate token
    let result = validate_password_reset_token(
        &ctx,
        ValidatePasswordResetTokenInput {
            token: "expired-token".to_string(),
            callback_url: "https://auth.example.com/reset".to_string(),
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
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
}

// -------------------- Reset password --------------------

#[tokio::test]
async fn reset_password_updates_password_and_consumes_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    create_reset_token(
        &ctx,
        &user_id,
        "valid-token",
        Utc::now() + Duration::hours(1),
    )
    .await;

    // ----- Reset password
    reset_password(
        &ctx,
        ResetPasswordInput {
            token: "valid-token".to_string(),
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
                user_id: user_id.clone(),
                password: "new-password123".to_string(),
            },
        )
        .await
        .is_ok()
    );

    // ----- Verify token consumption
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{RESET_PREFIX}valid-token"))
        .await
        .unwrap();

    assert!(verification.is_none());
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    create_reset_token(
        &ctx,
        &user_id,
        "expired-token",
        Utc::now() - Duration::minutes(1),
    )
    .await;

    // ----- Reset password
    let result = reset_password(
        &ctx,
        ResetPasswordInput {
            token: "expired-token".to_string(),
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
    let user_id = create_user_with_password(&ctx, "test@example.com").await;

    create_reset_token(
        &ctx,
        &user_id,
        "valid-token",
        Utc::now() + Duration::hours(1),
    )
    .await;

    // ----- Reset password
    let result = reset_password(
        &ctx,
        ResetPasswordInput {
            token: "valid-token".to_string(),
            new_password: "short".to_string(),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidPassword)));
}
