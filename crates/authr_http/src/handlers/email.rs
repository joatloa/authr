use actix_web::{HttpMessage, HttpRequest, HttpResponse, http::header, web};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use authr_core::{context::AuthrContext, database::AuthDatabase, error::AuthrCoreError};
use authr_operations::{
    auth::MetadataConfig,
    email::{
        ChangeEmailInput, ChangeEmailResult, SendVerificationEmailInput, VerifyEmailInput,
        change_email as change_email_operation,
        send_verification_email as send_verification_email_operation,
        verify_email as verify_email_operation,
    },
};

use crate::{
    cookies::{build_session_cookie, extract_session_token},
    error::ServerError,
    middleware::session::get_authenticated_session,
    utils::{request_metadata, request_origin},
};

// -------------------- Send Verification Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendVerificationEmailRequest {
    pub email: String,
    /// Unvalidated URL to redirect to after successful verification.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.send_verification_email", skip_all)]
pub async fn send_verification_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SendVerificationEmailRequest>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();

    // ----- Send verification email
    send_verification_email_operation(
        ctx.get_ref(),
        SendVerificationEmailInput {
            email: body.email,
            request_origin: request_origin(&req)?,
            callback_url: body.callback_url,
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(json!({
        "status": true
    })))
}

// -------------------- Change Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeEmailRequest {
    pub new_email: String,
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.change_email", skip_all)]
pub async fn change_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<ChangeEmailRequest>,
) -> Result<HttpResponse, ServerError> {
    let (user_id, session_token) = {
        let extensions = req.extensions();
        let authenticated = get_authenticated_session(&extensions)?;

        (
            authenticated.user.id.to_string(),
            authenticated.token.to_string(),
        )
    };

    // ----- Change Email
    let result = change_email_operation(
        ctx.get_ref(),
        ChangeEmailInput {
            user_id,
            session_token,
            new_email: body.new_email.clone(),
            request_origin: request_origin(&req)?,
            callback_url: body.callback_url.clone(),
        },
    )
    .await?;

    // ----- Build Response
    match result {
        ChangeEmailResult::EmailUpdated(user) => Ok(HttpResponse::Ok().json(json!({
            "status": true,
            "message": "Email updated",
            "user": user,
        }))),
        ChangeEmailResult::VerificationEmailSent => Ok(HttpResponse::Ok().json(json!({
            "status": true,
            "message": "Verification email sent",
        }))),
        ChangeEmailResult::RequestIgnored => Ok(HttpResponse::Ok().json(json!({
            "status": true,
        }))),
    }
}

// -------------------- Verify Email --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyEmailQuery {
    pub token: String,
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

#[tracing::instrument(name = "auth.verify_email", skip_all)]
pub async fn verify_email<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    query: web::Query<VerifyEmailQuery>,
) -> Result<HttpResponse, ServerError> {
    let query = query.into_inner();

    // ----- Verify token
    let (ip_address, user_agent) = request_metadata(&req);

    let result = verify_email_operation(
        ctx.get_ref(),
        VerifyEmailInput {
            token: query.token,
            request_origin: request_origin(&req)?,
            callback_url: query.callback_url,
            session_token: extract_session_token(&req),
        },
        MetadataConfig {
            ip_address,
            user_agent,
        },
    )
    .await;

    let result = match result {
        Ok(result) => result,
        Err(error) => {
            let callback_url = error.callback_url.as_deref();

            match error.error {
                AuthrCoreError::InvalidVerificationToken => {
                    return redirect_or_error(
                        callback_url,
                        "INVALID_TOKEN",
                        ServerError::InvalidVerificationToken,
                    );
                }
                AuthrCoreError::VerificationExpired => {
                    return redirect_or_error(
                        callback_url,
                        "TOKEN_EXPIRED",
                        ServerError::VerificationExpired,
                    );
                }
                AuthrCoreError::UserNotFound => {
                    return redirect_or_error(
                        callback_url,
                        "USER_NOT_FOUND",
                        ServerError::UserNotFound,
                    );
                }
                error => return Err(error.into()),
            }
        }
    };

    // ----- Build response
    let mut response = HttpResponse::Ok();

    if let Some(session) = &result.session {
        response.cookie(build_session_cookie(session));
    }

    if let Some(callback_url) = result.callback_url {
        Ok(response
            .status(actix_web::http::StatusCode::FOUND)
            .append_header((header::LOCATION, callback_url))
            .finish())
    } else {
        Ok(response.json(json!({
            "status": true,
            "user": result.user
        })))
    }
}

// -------------------- Helpers --------------------

fn redirect_or_error(
    callback_url: Option<&str>,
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
