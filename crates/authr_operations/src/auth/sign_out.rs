use url::Url;

use authr_core::{context::AuthrContext, database::AuthDatabase};

use crate::utils::create_provider_logout_url;

// -------------------- Sign Out --------------------

/// Input for signing out the current user.
///
/// This type contains a raw session token and should not be logged.
#[derive(Clone, Default)]
pub struct SignOutInput {
    /// The raw session token extracted from the session cookie.
    pub session_token: Option<String>,
    /// Validated post-logout redirect URI.
    pub post_logout_redirect_uri: Option<Url>,
    /// State to pass to the provider logout endpoint.
    pub state: Option<String>,
}

/// Result of signing out the current user.
#[derive(Debug, Clone, Default)]
pub struct SignOutResult {
    /// Provider logout URL, if an OIDC provider supports RP-initiated logout.
    pub provider_logout_url: Option<Url>,
}

/// Consumes the current session and optionally generates a provider logout URL.
///
/// Session consumption is best-effort: failures are logged but do not prevent
/// sign-out from completing. Provider logout is attempted only when an active
/// session was successfully consumed.
///
/// # Example
///
/// ```ignore
/// let result = sign_out(&ctx, SignOutInput {
///     session_token: Some(session_token),
///     post_logout_redirect_uri: Some(
///         Url::parse("https://app.example.com/logout")?
///     ),
///     state: Some("logout-state".to_owned()),
/// }).await?;
///
/// if let Some(url) = result.provider_logout_url {
///     // Redirect the user to the provider's logout endpoint.
/// }
/// ```
#[tracing::instrument(target = "operations::auth::sign_out", skip_all)]
pub async fn sign_out<D: AuthDatabase + 'static>(
    ctx: &AuthrContext<D>,
    input: SignOutInput,
) -> SignOutResult {
    let store = ctx.store();

    // ----- Consume current session
    let current_session = if let Some(token) = input.session_token.as_deref() {
        match store.consume_session_by_token(token).await {
            Ok(Some(session)) => {
                tracing::info!(
                    session_id = %session.id,
                    user_id = %session.user_id,
                    "Session consumed successfully"
                );

                Some(session)
            }
            Ok(None) => {
                tracing::debug!("No matching session found");
                None
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "Failed to consume session during sign-out"
                );

                None
            }
        }
    } else {
        tracing::debug!("Sign-out requested without a session token");
        None
    };

    // ----- Generate provider logout URL
    let provider_logout_url = if let Some(session) = current_session {
        tracing::debug!(
            user_id = %session.user_id,
            "Attempting provider logout"
        );

        create_provider_logout_url(
            ctx,
            session.user_id,
            input.post_logout_redirect_uri.as_ref(),
            input.state.as_deref(),
        )
        .await
    } else {
        tracing::debug!("Skipping provider logout: no active session");
        None
    };

    SignOutResult {
        provider_logout_url,
    }
}
