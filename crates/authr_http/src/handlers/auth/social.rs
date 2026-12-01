use actix_web::{HttpRequest, HttpResponse, http::header, web};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use authr_core::{context::AuthrContext, database::AuthDatabase};
use authr_operations::{
    account::{
        AccountSummary, CallbackLinkSocialAccountInput, CallbackLinkSocialAccountResult,
        callback_link_social_account,
    },
    auth::{
        MetadataConfig,
        oauth::{
            OAuthCallbackInput, OAuthCallbackResult, SignInSocialInput,
            callback as callback_operation, sign_in_social as sign_in_social_operation,
        },
    },
};

use crate::{
    cookies::{
        build_oauth_binding_cookie, build_removal_oauth_binding_cookie, build_session_cookie,
        oauth_binding_cookie_name,
    },
    error::ServerError,
    utils::{OAuthCallbackFlow, identify_oauth_callback, request_metadata, request_origin},
};

// -------------------- Social Sign In --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInSocialRequest {
    /// ID of the configured OAuth provider.
    pub provider: String,

    /// Unvalidated application URL to redirect to after authentication.
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,

    /// Return the authorization URL without redirecting.
    #[serde(default)]
    pub disable_redirect: bool,

    /// Override the provider's default OAuth scopes.
    pub scopes: Option<Vec<String>>,
}

#[tracing::instrument(
    name = "auth.sign_in_social",
    skip_all,
    fields(
        provider = %body.provider,
        disable_redirect = body.disable_redirect,
        has_callback_url = body.callback_url.is_some(),
        has_custom_scopes = body.scopes.is_some()
    ),
    err
)]
pub async fn sign_in_social<D: AuthDatabase + 'static>(
    req: HttpRequest,
    ctx: web::Data<AuthrContext<D>>,
    body: web::Json<SignInSocialRequest>,
) -> Result<HttpResponse, ServerError> {
    let body = body.into_inner();

    // ----- Initiate Social Sign In
    let result = sign_in_social_operation(
        ctx.get_ref(),
        SignInSocialInput {
            provider_id: body.provider,
            request_origin: request_origin(&req)?,
            callback_url: body.callback_url,
            scopes: body.scopes,
        },
    )
    .await?;

    let binding_cookie = build_oauth_binding_cookie(&result.state, result.browser_binding_token);

    // ----- Return Authorization URL
    if body.disable_redirect {
        return Ok(HttpResponse::Ok().cookie(binding_cookie).json(json!({
            "url": result.authorization_url,
        })));
    }

    // ----- Redirect to Provider
    Ok(HttpResponse::Found()
        .append_header((header::LOCATION, result.authorization_url.to_string()))
        .cookie(binding_cookie)
        .finish())
}

// -------------------- OAuth Callback --------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub state: Option<String>,
}

#[tracing::instrument(
    name = "auth.oauth_callback",
    skip_all,
    fields(
        provider = %path.as_str(),
        has_code = query.code.is_some(),
        has_state = query.state.is_some()
    ),
    err
)]
pub async fn callback<D: AuthDatabase + 'static>(
    req: HttpRequest,
    query: web::Query<OAuthCallbackQuery>,
    ctx: web::Data<AuthrContext<D>>,
    path: web::Path<String>,
) -> Result<HttpResponse, ServerError> {
    // ----- Extract Callback Parameters
    let provider_id = path.into_inner();
    let query = query.into_inner();

    let state = query
        .state
        .as_deref()
        .ok_or(ServerError::InvalidCallbackUrl)?;

    // ----- Extract Request Metadata
    let request_origin = request_origin(&req)?;
    let (ip_address, user_agent) = request_metadata(&req);

    // ----- Identify Callback Flow
    let flow = identify_oauth_callback(ctx.get_ref(), state).await?;

    // ----- Extract Browser-Binding Token
    let binding_cookie_name = oauth_binding_cookie_name(state);

    let browser_binding_token = req
        .cookie(&binding_cookie_name)
        .map(|cookie| cookie.value().to_owned());

    // ----- Execute Callback
    match flow {
        OAuthCallbackFlow::SignIn => {
            let result = callback_operation(
                ctx.get_ref(),
                OAuthCallbackInput {
                    provider_id,
                    code: query.code,
                    error: query.error,
                    error_description: query.error_description,
                    state: Some(state.to_owned()),
                    browser_binding_token,
                    request_origin,
                },
                MetadataConfig {
                    ip_address,
                    user_agent,
                },
            )
            .await?;

            match result {
                OAuthCallbackResult::Authenticated {
                    callback_url,
                    user,
                    session,
                } => {
                    let mut response = if let Some(callback_url) = callback_url {
                        let mut response = HttpResponse::Found();
                        response.append_header((header::LOCATION, callback_url));
                        response
                    } else {
                        HttpResponse::Ok()
                    };

                    Ok(response
                        .cookie(build_session_cookie(&session))
                        .cookie(build_removal_oauth_binding_cookie(state))
                        .json(json!({
                            "status": true,
                            "user": user,
                        })))
                }
                OAuthCallbackResult::RedirectError { error, description } => {
                    Ok(HttpResponse::BadRequest()
                        .cookie(build_removal_oauth_binding_cookie(state))
                        .json(json!({
                            "error": error,
                            "errorDescription": description,
                        })))
                }
            }
        }
        OAuthCallbackFlow::LinkAccount => {
            let result = callback_link_social_account(
                ctx.get_ref(),
                CallbackLinkSocialAccountInput {
                    provider_id,
                    code: query.code,
                    error: query.error,
                    error_description: query.error_description,
                    state: state.to_owned(),
                    browser_binding_token,
                    request_origin,
                },
            )
            .await?;

            match result {
                CallbackLinkSocialAccountResult::Linked {
                    account,
                    callback_url,
                } => {
                    if let Some(callback_url) = callback_url {
                        Ok(HttpResponse::Found()
                            .append_header((header::LOCATION, callback_url))
                            .cookie(build_removal_oauth_binding_cookie(state))
                            .finish())
                    } else {
                        Ok(HttpResponse::Ok()
                            .cookie(build_removal_oauth_binding_cookie(state))
                            .json(json!({
                                "status": true,
                                "accounts": AccountSummary::from(&account),
                            })))
                    }
                }
                CallbackLinkSocialAccountResult::ProviderError {
                    callback_url,
                    error,
                    description,
                } => {
                    if let Some(callback_url) = callback_url {
                        let mut url =
                            Url::parse(&callback_url).map_err(|_| ServerError::Internal)?;

                        url.query_pairs_mut().append_pair("error", &error);

                        if let Some(description) = description.as_deref() {
                            url.query_pairs_mut()
                                .append_pair("error_description", description);
                        }

                        Ok(HttpResponse::Found()
                            .cookie(build_removal_oauth_binding_cookie(state))
                            .append_header((header::LOCATION, url.to_string()))
                            .finish())
                    } else {
                        Ok(HttpResponse::BadRequest()
                            .cookie(build_removal_oauth_binding_cookie(state))
                            .json(json!({
                                "error": error,
                                "errorDescription": description,
                            })))
                    }
                }
            }
        }
    }
}
