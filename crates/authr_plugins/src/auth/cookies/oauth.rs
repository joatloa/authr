use uniroute::{Cookie, CookieDuration, SameSite};

/// Prefix for cookies binding OAuth transactions to the initiating browser.
pub const OAUTH_BINDING_COOKIE_PREFIX: &str = "authr_oauth_";

/// Returns the cookie name associated with an OAuth state.
pub fn oauth_binding_cookie_name(state: &str) -> String {
    format!("{OAUTH_BINDING_COOKIE_PREFIX}{state}")
}

/// Builds a short-lived cookie binding an OAuth transaction to a browser.
pub fn build_oauth_binding_cookie(state: &str, token: String) -> Cookie<'static> {
    Cookie::build(Cookie::new(oauth_binding_cookie_name(state), token))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(CookieDuration::minutes(10))
        .build()
}

/// Builds a removal cookie for an OAuth transaction.
pub fn build_removal_oauth_binding_cookie(state: &str) -> Cookie<'static> {
    let mut cookie = Cookie::build(Cookie::new(oauth_binding_cookie_name(state), ""))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path("/")
        .build();

    cookie.make_removal();
    cookie
}
