use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, FRONTEND_ORIGIN};

pub const SIGN_UP_PATH: &str = "/api/sign-up/email";

pub async fn sign_up(router: &Router, body: Value) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let request = TestRequest::post()
        .uri(format!("{BACKEND_ORIGIN}{SIGN_UP_PATH}"))
        .insert_header(("origin", FRONTEND_ORIGIN))
        .set_json(body);

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}

pub fn error_message(body: &Value) -> &str {
    body["error"]
        .as_str()
        .expect("response should contain an error")
}

pub fn set_cookie<'a>(headers: &'a uniroute::HeaderMap) -> Option<&'a str> {
    headers
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
}
