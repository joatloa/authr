use authr_plugins::auth::handlers::password::RESET_PASSWORD_PATH;
use serde_json::Value;
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN};

pub async fn request_reset_password(
    router: &Router,
    body: Value,
    query: &str,
) -> (StatusCode, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN, BASE_PATH, RESET_PASSWORD_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}
