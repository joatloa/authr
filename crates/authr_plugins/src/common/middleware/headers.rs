use uniroute::{
    HttpRequest, HttpResponse, Next, Payload, UnirouteError,
    header::{self, HeaderValue},
};

/// Prevents responses from being stored by browsers and intermediary caches.
#[tracing::instrument(target = "middleware::no_store", skip_all, err)]
pub async fn no_store(
    request: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    let mut response = next.call(request, payload).await?;

    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok(response)
}

/// Prevents the request URL from being sent as a referrer to other origins.
#[tracing::instrument(target = "middleware::no_referrer", skip_all, err)]
pub async fn no_referrer(
    request: HttpRequest,
    payload: Payload,
    next: Next,
) -> Result<HttpResponse, UnirouteError> {
    let mut response = next.call(request, payload).await?;

    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );

    Ok(response)
}
