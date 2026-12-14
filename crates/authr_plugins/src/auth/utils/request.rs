use uniroute::{HttpRequest, header::USER_AGENT};

// -------------------- Request Metadata --------------------

/// Extracts request metadata used when creating sessions.
pub fn request_metadata(req: &HttpRequest) -> (Option<String>, Option<String>) {
    let ip_address = req.peer_addr().map(|address| address.to_string());

    let user_agent = req
        .headers()
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    (ip_address, user_agent)
}
