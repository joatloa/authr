use authr_plugins::auth::handlers::email::VERIFY_EMAIL_PATH;
use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, FRONTEND_ORIGIN};

pub async fn request_verify_email(
    router: &Router,
    token: Option<&str>,
    query: &str,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!("{}{}?{query}", BACKEND_ORIGIN, VERIFY_EMAIL_PATH))
        .insert_header(("origin", FRONTEND_ORIGIN));

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    // Redirect responses have no JSON body
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, headers, body)
}
