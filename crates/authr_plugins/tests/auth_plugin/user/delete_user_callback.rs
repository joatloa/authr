use authr_plugins::auth::handlers::user::DELETE_USER_CALLBACK_PATH;
use serde_json::Value;
use uniroute::{
    HeaderMap, Router, StatusCode,
    test::{TestRequest, call_service, read_body_json},
};

use crate::common::{BACKEND_ORIGIN, BASE_PATH, FRONTEND_ORIGIN};

pub async fn delete_user_callback(
    router: &Router,
    token: Option<&str>,
    query: &str,
) -> (StatusCode, HeaderMap, Value) {
    // ----- Execute request
    let mut request = TestRequest::get()
        .uri(format!(
            "{}{}{}?{query}",
            BACKEND_ORIGIN, BASE_PATH, DELETE_USER_CALLBACK_PATH
        ))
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
