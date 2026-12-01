use std::sync::Arc;

use authr_common::types::User;
use authr_core::error::AuthrCoreError;
use authr_operations::email::{
    ChangeEmailInput, ChangeEmailResult, SendVerificationEmailInput, VERIFICATION_PREFIX_EMAIL,
    VerifyEmailInput, change_email, send_verification_email, verify_email,
};
use chrono::{Duration, Utc};
use url::Url;
use uuid::Uuid;

mod common;
use crate::common::{
    REQUEST_ORIGIN, TEST_EMAIL, create_context, create_context_with_email_change,
    create_context_with_verification, create_user_with_credential, create_verification,
    fixtures::metadata_config,
    integrations::{MockChangeEmailSender, MockEmailVerificationSender},
    log::init_tracing,
};

// ----- Helpers

fn change_email_input(user: &User, session_token: String, new_email: &str) -> ChangeEmailInput {
    ChangeEmailInput {
        user_id: user.id.to_string(),
        session_token,
        new_email: new_email.to_string(),
        request_origin: REQUEST_ORIGIN.to_string(),
        callback_url: None,
    }
}

// -------------------- Send Verification --------------------

#[tokio::test]
async fn send_verification_email_requires_sender() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: TEST_EMAIL.to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::EmailVerificationSenderMissing)
    ));
}

#[tokio::test]
async fn send_verification_email_ignores_unknown_email() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "unknown@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_ignores_already_verified_user() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), false).await;

    create_user_with_credential(&ctx, TEST_EMAIL, true).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: TEST_EMAIL.to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn send_verification_email_sends_normalized_address_and_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), false).await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: "  USER@EXAMPLE.COM  ".to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("https://app.example.com/dashboard".to_string()),
        },
    )
    .await;

    // ----- Verify response
    assert!(result.is_ok());

    let sent = sender.sent().expect("verification email should be sent");

    // ----- Verify email sender
    assert_eq!(sent.email, TEST_EMAIL);

    let url = Url::parse(&sent.url).unwrap();

    assert_eq!(url.origin().ascii_serialization(), REQUEST_ORIGIN);
    assert_eq!(url.path(), "/api/auth/verify-email");

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

    assert_eq!(query.get("token"), Some(&sent.token));
    assert_eq!(
        query.get("callbackURL"),
        Some(&"https://app.example.com/dashboard".to_string())
    );

    // ----- Verify store
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await
        .unwrap()
        .expect("verification should be stored");

    assert_eq!(verification.value, user.id.to_string());
}

#[tokio::test]
async fn send_verification_email_cleans_up_after_delivery_failure() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::failing());
    let ctx = create_context_with_verification(Some(sender.clone()), false).await;

    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: TEST_EMAIL.to_string(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::VerificationEmailDeliveryFailed)
    ));

    let sent = sender.sent().expect("delivery attempt should be recorded");

    // ----- Verify store
    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await
        .unwrap();

    assert!(verification.is_none());
}

// -------------------- Verify Email --------------------

#[tokio::test]
async fn verify_email_requires_enabled_verification() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: Uuid::new_v4().to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(
        matches!(result, Err(error) if matches!(error.error, AuthrCoreError::FeatureDisabled(_)))
    );
}

#[tokio::test]
async fn verify_email_rejects_unknown_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: Uuid::new_v4().to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(error) if matches!(error.error, AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn verify_email_rejects_expired_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.into(),
        Utc::now() - Duration::minutes(1),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(
        matches!(result, Err(error) if matches!(error.error, AuthrCoreError::VerificationExpired))
    );

    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{token}"))
        .await
        .unwrap();

    assert!(verification.is_none());
}

#[tokio::test]
async fn verify_email_rejects_missing_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;
    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        Uuid::new_v4().into(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(error) if matches!(error.error, AuthrCoreError::UserNotFound)));
}

#[tokio::test]
async fn verify_email_marks_user_as_verified() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.into(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.user.email_verified);
    assert!(result.session.is_none());
    assert!(!result.already_verified);
    assert!(!result.is_email_change);
    assert_eq!(result.user.id, user.id);

    // ----- Verify token consumption
    let second_attempt = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    assert!(matches!(
        second_attempt,
        Err(error) if matches!(error.error, AuthrCoreError::InvalidVerificationToken)
    ));
}

#[tokio::test]
async fn verify_email_reports_already_verified_user() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;

    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, true).await;

    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.into(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(result.user.email_verified);
    assert!(result.session.is_none());
    assert!(result.already_verified);
    assert!(!result.is_email_change);
    assert_eq!(result.user.id, user.id);
}

// ---- Callback Url

#[tokio::test]
async fn verify_email_returns_resolved_callback_url() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = uuid::Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.to_string(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token,
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("/verified?source=email#complete".to_owned()),
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify callback URL
    assert_eq!(
        result.callback_url.as_deref(),
        Some("https://app.example.com/verified?source=email#complete")
    );
    assert!(result.user.email_verified);
}

#[tokio::test]
async fn verify_email_rejects_disallowed_callback_url_before_consuming_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = uuid::Uuid::new_v4().to_string();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.to_string(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token,
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("https://untrusted.example.net/verified".to_owned()),
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    let error = result.unwrap_err();
    assert!(matches!(error.error, AuthrCoreError::InvalidCallbackUrl));
    assert!(error.callback_url.is_none());

    // ----- Verify token remains available
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn verify_email_returns_no_callback_when_none_was_supplied() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = uuid::Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.to_string(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token,
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify callback URL
    assert!(result.callback_url.is_none());
}

#[tokio::test]
async fn verify_email_rejects_malformed_request_origin_without_consuming_token() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, false).await;
    let (user, _, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = uuid::Uuid::new_v4().to_string();
    let identifier = format!("{VERIFICATION_PREFIX_EMAIL}{token}");

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.to_string(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token,
            request_origin: "not a URL".to_owned(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await;

    // ----- Verify response
    let error = result.unwrap_err();
    assert!(matches!(error.error, AuthrCoreError::InvalidRequestOrigin));
    assert!(error.callback_url.is_none());

    // ----- Verify token remains available
    assert!(
        ctx.store()
            .find_verification_by_identifier(&identifier)
            .await
            .unwrap()
            .is_some()
    );
}

// -------------------- Change Email --------------------

#[tokio::test]
async fn change_email_requires_enabled_feature() {
    init_tracing();

    // ----- Setup
    let ctx = create_context().await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session.token, "new@example.com"),
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::FeatureDisabled("Changing email"))
    ));
}

#[tokio::test]
async fn change_email_rejects_unchanged_email() {
    init_tracing();

    // ----- Setup
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let ctx = create_context_with_email_change(None, Some(change_sender.clone()), false).await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        change_email_input(&user, session.token, " USER@example.com "),
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::EmailUnchanged)));
    assert!(change_sender.sent().is_none());
}

#[tokio::test]
async fn change_email_ignores_existing_email() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx = create_context_with_email_change(
        Some(email_sender.clone()),
        Some(change_sender.clone()),
        false,
    )
    .await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    create_user_with_credential(&ctx, "existing@example.com", false).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: "existing@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(result, ChangeEmailResult::RequestIgnored));
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, TEST_EMAIL);
}

#[tokio::test]
async fn change_email_updates_unverified_user_immediately_when_configured() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_email_change(None, None, true).await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: " NEW@example.com ".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    let ChangeEmailResult::EmailUpdated(updated_user) = result else {
        panic!("email should be updated immediately");
    };

    assert_eq!(updated_user.email, "new@example.com");
    assert!(!updated_user.email_verified);

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "new@example.com");
    assert!(!stored_user.email_verified);
}

#[tokio::test]
async fn change_email_sends_verification_to_new_address_for_unverified_user() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(Some(email_sender.clone()), Some(change_sender), false)
            .await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request email change
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: "new@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify response
    assert!(matches!(result, ChangeEmailResult::VerificationEmailSent));

    let sent = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(sent.email, "new@example.com");

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, TEST_EMAIL);
    assert!(!stored_user.email_verified);

    // ----- Verify new email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: sent.token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    assert_eq!(result.user.email, "new@example.com");
    assert!(!result.user.email_verified);
    assert!(!result.already_verified);
    assert!(result.is_email_change);
}

#[tokio::test]
async fn change_email_confirms_current_address_then_verifies_new_address() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx = create_context_with_email_change(
        Some(email_sender.clone()),
        Some(change_sender.clone()),
        false,
    )
    .await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, true).await;

    // ----- Request email change
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: "new@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify confirmation email
    assert!(matches!(result, ChangeEmailResult::VerificationEmailSent));

    let confirmation = change_sender
        .sent()
        .expect("confirmation email should be sent to the current address");

    assert_eq!(confirmation.user.email, TEST_EMAIL);
    assert_eq!(confirmation.new_email, "new@example.com");

    // ----- Confirm current email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: confirmation.token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    assert!(result.is_email_change);
    assert!(result.session.is_none());
    assert_eq!(result.user.email, TEST_EMAIL);

    let new_email_verification = email_sender
        .sent()
        .expect("verification email should be sent to the new address");

    assert_eq!(new_email_verification.email, "new@example.com");

    // ----- Verify new email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token: new_email_verification.token.clone(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    assert!(result.is_email_change);
    assert!(result.session.is_none());
    assert_eq!(result.user.email, "new@example.com");
    assert!(result.user.email_verified);

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, "new@example.com");
    assert!(stored_user.email_verified);
}

#[tokio::test]
async fn change_email_returns_delivery_error_and_removes_verification() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::failing());
    let change_sender = Arc::new(MockChangeEmailSender::new());

    let ctx =
        create_context_with_email_change(Some(email_sender.clone()), Some(change_sender), false)
            .await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Request email change
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: "new@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::VerificationEmailDeliveryFailed)
    ));

    let sent = email_sender
        .sent()
        .expect("sender should have received the attempted email");

    let verification = ctx
        .store()
        .find_verification_by_identifier(&format!("{VERIFICATION_PREFIX_EMAIL}{}", sent.token))
        .await
        .unwrap();

    assert!(verification.is_none());

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, TEST_EMAIL);
}

#[tokio::test]
async fn change_email_requires_verification_sender_when_immediate_update_is_disabled() {
    init_tracing();

    // ----- Setup
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let ctx = create_context_with_email_change(None, Some(change_sender), false).await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: "new@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: None,
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(
        result,
        Err(AuthrCoreError::EmailVerificationSenderMissing)
    ));

    let stored_user = ctx
        .store()
        .find_user_by_id(&user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_user.email, TEST_EMAIL);
}

// -------------------- Verification URL Variations --------------------

#[tokio::test]
async fn send_verification_email_omits_missing_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), false).await;

    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Send verification email
    send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: TEST_EMAIL.to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
        },
    )
    .await
    .unwrap();

    // ----- Verify email URL
    let sent = sender.sent().expect("verification email should be sent");
    let url = Url::parse(&sent.url).unwrap();
    assert!(url.query_pairs().all(|(key, _)| key != "callbackURL"));
}

#[tokio::test]
async fn send_verification_email_rejects_disallowed_callback_url() {
    init_tracing();

    // ----- Setup
    let sender = Arc::new(MockEmailVerificationSender::new());
    let ctx = create_context_with_verification(Some(sender.clone()), false).await;

    create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    // ----- Send verification email
    let result = send_verification_email(
        &ctx,
        SendVerificationEmailInput {
            email: TEST_EMAIL.to_owned(),
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: Some("https://untrusted.example.net/verified".to_owned()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
    assert!(sender.sent().is_none());
}

#[tokio::test]
async fn change_email_rejects_disallowed_callback_url() {
    init_tracing();

    // ----- Setup
    let email_sender = Arc::new(MockEmailVerificationSender::new());
    let change_sender = Arc::new(MockChangeEmailSender::new());
    let ctx = create_context_with_email_change(
        Some(email_sender.clone()),
        Some(change_sender.clone()),
        false,
    )
    .await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, true).await;

    // ----- Change email
    let result = change_email(
        &ctx,
        ChangeEmailInput {
            user_id: user.id.to_string(),
            session_token: session.token,
            new_email: "new@example.com".to_string(),
            request_origin: REQUEST_ORIGIN.to_string(),
            callback_url: Some("https://untrusted.example.net/verified".to_owned()),
        },
    )
    .await;

    // ----- Verify response
    assert!(matches!(result, Err(AuthrCoreError::InvalidCallbackUrl)));
    assert!(email_sender.sent().is_none());
    assert!(change_sender.sent().is_none());
}

// -------------------- Automatic Sign-In After Verification --------------------

#[tokio::test]
async fn verify_email_reuses_the_current_session_when_auto_sign_in_is_enabled() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, true).await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.into(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token,
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
            session_token: Some(session.token),
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify session reuse
    assert_eq!(result.session.unwrap().id, session.id);
}

#[tokio::test]
async fn verify_email_creates_a_session_when_auto_sign_in_is_enabled_without_current_session() {
    init_tracing();

    // ----- Setup
    let ctx = create_context_with_verification(None, true).await;

    let (user, session, _) = create_user_with_credential(&ctx, TEST_EMAIL, false).await;

    let token = Uuid::new_v4().to_string();

    create_verification(
        &ctx,
        VERIFICATION_PREFIX_EMAIL,
        &token,
        user.id.into(),
        Utc::now() + Duration::minutes(10),
    )
    .await;

    // ----- Verify email
    let result = verify_email(
        &ctx,
        VerifyEmailInput {
            token,
            request_origin: REQUEST_ORIGIN.to_owned(),
            callback_url: None,
            session_token: None,
        },
        metadata_config(),
    )
    .await
    .unwrap();

    // ----- Verify session creation
    let new_session = result
        .session
        .expect("automatic sign-in should create a session");
    assert_ne!(new_session.id, session.id);
    assert_eq!(new_session.user_id, user.id);
}
