use std::time::{Duration as StdDuration, Instant};

use actix_web::{HttpRequest, HttpResponse, http::header, web};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use authr_common::types::Session;
use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};
use authr_operations::email::{
    SendVerificationEmailInput, VerifyEmailInput,
    send_verification_email as send_verification_email_operation,
    verify_email as verify_email_operation,
};

use crate::{
    cookies::{build_session_cookie, extract_session_token},
    error::ServerError,
    middleware::session::resolve_session,
    utils::request_origin,
};

// -------------------- Send Verification Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendVerificationEmailRequest {
    pub email: String,
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.send_verification_email", skip_all)]
pub async fn send_verification_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SendVerificationEmailRequest>,
) -> Result<HttpResponse, ServerError> {
    if !ctx.config().email_verification.enabled {
        return Err(ServerError::EmailVerificationDisabled);
    }

    let body = body.into_inner();
    let email = body.email.trim().to_lowercase();

    if !ctx.is_email_valid(&email) {
        return Err(ServerError::InvalidEmail);
    }

    // ----- Resolve optional authenticated session
    let authenticated = if let Some(token) = extract_session_token(&req) {
        resolve_session(ctx.get_ref(), &token).await?
    } else {
        None
    };

    // ----- Authenticated request
    if let Some(authenticated) = authenticated {
        if authenticated.user.email.to_lowercase() != email {
            return Err(ServerError::EmailMismatch);
        }

        if authenticated.user.email_verified {
            return Err(ServerError::EmailAlreadyVerified);
        }

        let request_origin = request_origin(&ctx, &req)?;

        send_verification_email_operation(
            ctx.get_ref(),
            SendVerificationEmailInput {
                email,
                callback_url: body.callback_url,
            },
            &request_origin,
        )
        .await?;

        return Ok(HttpResponse::Ok().json(json!({
            "status": true
        })));
    }

    // ----- Unauthenticated request
    // Keep the response timing similar whether the email exists or not.
    const MINIMUM_RESPONSE_TIME: StdDuration = StdDuration::from_millis(500);

    let started = Instant::now();

    let request_origin = request_origin(&ctx, &req)?;

    let result = send_verification_email_operation(
        ctx.get_ref(),
        SendVerificationEmailInput {
            email,
            callback_url: body.callback_url,
        },
        &request_origin,
    )
    .await;

    let elapsed = started.elapsed();

    if elapsed < MINIMUM_RESPONSE_TIME {
        tokio::time::sleep(MINIMUM_RESPONSE_TIME - elapsed).await;
    }

    result?;

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Verify Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyEmailQuery {
    pub token: String,
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.verify_email", skip_all)]
pub async fn verify_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    query: web::Query<VerifyEmailQuery>,
) -> Result<HttpResponse, ServerError> {
    if !ctx.config().email_verification.enabled {
        return Err(ServerError::EmailVerificationDisabled);
    }

    let query = query.into_inner();

    // ----- Validate callback URL
    let request_origin = request_origin(&ctx, &req)?;
    let callback_url = validate_callback_url(query.callback_url.as_deref(), &request_origin)?;

    // ----- Verify token
    let result =
        verify_email_operation(ctx.get_ref(), VerifyEmailInput { token: query.token }).await;

    let result = match result {
        Ok(result) => result,
        Err(AuthrCoreError::InvalidVerificationToken) => {
            return redirect_or_error(
                callback_url.as_ref(),
                "INVALID_TOKEN",
                ServerError::InvalidVerificationToken,
            );
        }
        Err(AuthrCoreError::VerificationExpired) => {
            return redirect_or_error(
                callback_url.as_ref(),
                "TOKEN_EXPIRED",
                ServerError::VerificationExpired,
            );
        }
        Err(AuthrCoreError::UserNotFound) => {
            return redirect_or_error(
                callback_url.as_ref(),
                "USER_NOT_FOUND",
                ServerError::UserNotFound,
            );
        }
        Err(error) => return Err(error.into()),
    };

    let user = result.user;

    // ----- Automatic sign-in
    let mut response = if ctx.config().email_verification.auto_sign_in {
        let existing_session = if let Some(token) = extract_session_token(&req) {
            resolve_session(ctx.get_ref(), &token).await?
        } else {
            None
        };

        // Reuse a session belonging to this user. Otherwise create a new one.
        let session = match existing_session {
            Some(mut authenticated) if authenticated.user.id == user.id => {
                authenticated.session.token = authenticated.token;
                authenticated.session
            }
            _ => {
                let session = Session::new(
                    user.id,
                    req.peer_addr().map(|address| address.ip().to_string()),
                    req.headers()
                        .get(header::USER_AGENT)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                );

                ctx.store()
                    .create_session(session, ctx.session_lifetime(true))
                    .await?
            }
        };

        HttpResponse::Ok()
            .cookie(build_session_cookie(&session))
            .json(json!({
                "status": true,
                "user": user
            }))
    } else {
        HttpResponse::Ok().json(json!({
            "status": true,
            "user": user
        }))
    };

    // ----- Redirect after successful verification
    if let Some(callback_url) = callback_url {
        response = HttpResponse::Found()
            .append_header((header::LOCATION, callback_url.as_str()))
            .finish();
    }

    Ok(response)
}

// -------------------- Helpers --------------------

fn validate_callback_url(
    callback_url: Option<&str>,
    request_origin: &str,
) -> Result<Option<String>, ServerError> {
    let Some(callback_url) = callback_url else {
        return Ok(None);
    };

    let origin_url = Url::parse(request_origin).map_err(|_| ServerError::InvalidCallbackUrl)?;

    let callback = origin_url
        .join(callback_url)
        .map_err(|_| ServerError::InvalidCallbackUrl)?;

    if callback.origin() != origin_url.origin() || !matches!(callback.scheme(), "http" | "https") {
        return Err(ServerError::InvalidCallbackUrl);
    }

    Ok(Some(callback.to_string()))
}

fn redirect_or_error(
    callback_url: Option<&String>,
    error_code: &str,
    fallback: ServerError,
) -> Result<HttpResponse, ServerError> {
    let Some(callback_url) = callback_url else {
        return Err(fallback);
    };

    let mut url = Url::parse(callback_url).map_err(|_| ServerError::InvalidCallbackUrl)?;

    url.query_pairs_mut().append_pair("error", error_code);

    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, url.to_string()))
        .finish())
}
