use authr_plugins::auth::handlers::email::SEND_VERIFICATION_EMAIL_PATH;
use serde_json::Value;
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN};

pub async fn request_send_verification_email(
    router: &Router,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post()
        .uri(format!(
            "{}{}{}",
            BACKEND_ORIGIN, BASE_PATH, SEND_VERIFICATION_EMAIL_PATH
        ))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}
