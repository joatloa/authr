use authr_plugins::auth::handlers::session::REVOKE_SESSIONS_PATH;
use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, BASE_PATH};

pub async fn revoke_sessions(
    router: &Router,
    token: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::post().uri(format!(
        "{}{}{}",
        BACKEND_ORIGIN, BASE_PATH, REVOKE_SESSIONS_PATH
    ));

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let headers = response.headers().clone();
    let body = read_body_json(response).await.unwrap();

    (status, headers, body)
}
