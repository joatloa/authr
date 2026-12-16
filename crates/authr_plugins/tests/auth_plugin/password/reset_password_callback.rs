use authr_plugins::auth::handlers::password::RESET_PASSWORD_CALLBACK_PATH;
use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN};

pub async fn request_reset_password_callback(
    router: &Router,
    token: &str,
    query: &str,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let request = TestRequest::get()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN,
            BASE_PATH,
            RESET_PASSWORD_CALLBACK_PATH.replace("{token}", token)
        ))
        .insert_header(("origin", FRONTEND_ORIGIN));

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    // Redirect responses have no JSON body
    let body = read_body_json(response).await.unwrap_or(Value::Null);

    (status, headers, body)
}
