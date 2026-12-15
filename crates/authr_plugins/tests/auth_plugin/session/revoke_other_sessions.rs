use authr_plugins::auth::handlers::session::REVOKE_OTHER_SESSIONS_PATH;
use serde_json::Value;
use uniroute::{
    Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, BASE_PATH};

pub async fn revoke_other_sessions(router: &Router, token: Option<&str>) -> (StatusCode, Value) {
    // ----- Execute request
    let mut request = TestRequest::post().uri(format!(
        "{}{}{}",
        BACKEND_ORIGIN, BASE_PATH, REVOKE_OTHER_SESSIONS_PATH
    ));

    if let Some(token) = token {
        request = request.insert_header(("cookie", format!("authr_session={token}")));
    }

    let response = call_service(router, request).await.unwrap();

    // ----- Read response
    let status = response.status();
    let body = read_body_json(response).await.unwrap();

    (status, body)
}
