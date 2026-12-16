use serde_json::Value;

pub fn assert_error_message(body: &Value) -> &str {
    body["error"]
        .as_str()
        .expect("response should contain an error")
}

pub fn set_cookie<'a>(headers: &'a uniroute::HeaderMap) -> Option<&'a str> {
    headers
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
}
