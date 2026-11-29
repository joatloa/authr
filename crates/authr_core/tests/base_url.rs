use authr_core::config::BaseUrl;

#[test]
fn link_always_resolves_to_configured_url() {
    let base_url = BaseUrl::from("https://auth.example.com");

    let resolved = base_url
        .resolve(Some("other.example.com"), Some("http"))
        .unwrap();

    assert_eq!(resolved.as_str(), "https://auth.example.com/");
}

#[test]
fn list_resolves_allowed_request_origin() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    let resolved = base_url
        .resolve(Some("app.example.com"), Some("https"))
        .unwrap();

    assert_eq!(resolved.as_str(), "https://app.example.com/");
}

#[test]
fn list_falls_back_for_untrusted_request_host() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    let resolved = base_url
        .resolve(Some("attacker.example.com"), Some("https"))
        .unwrap();

    assert_eq!(resolved.as_str(), "https://auth.example.com/");
}

#[test]
fn list_falls_back_when_request_origin_is_missing() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    let resolved = base_url.resolve(None, None).unwrap();

    assert_eq!(resolved.as_str(), "https://auth.example.com/");
}

#[test]
fn list_falls_back_for_unsupported_request_scheme() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    let resolved = base_url
        .resolve(Some("app.example.com"), Some("ftp"))
        .unwrap();

    assert_eq!(resolved.as_str(), "https://auth.example.com/");
}

#[test]
fn callback_url_accepts_allowed_host_with_path_and_query() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(base_url.is_allowed("https://app.example.com/auth/callback?code=abc"));
}

#[test]
fn callback_url_rejects_untrusted_host() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(!base_url.is_allowed("https://attacker.example.com/callback"));
}

#[test]
fn callback_url_rejects_unsupported_scheme() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(!base_url.is_allowed("ftp://app.example.com/callback"));
}

#[test]
fn origin_validation_accepts_allowed_origin() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(base_url.is_origin_allowed("https://app.example.com"));
}

#[test]
fn origin_validation_rejects_path_query_and_fragment() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(!base_url.is_origin_allowed("https://app.example.com/path"));
    assert!(!base_url.is_origin_allowed("https://app.example.com?query=1"));
    assert!(!base_url.is_origin_allowed("https://app.example.com#fragment"));
}

#[test]
fn origin_validation_rejects_untrusted_host() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["app.example.com".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(!base_url.is_origin_allowed("https://attacker.example.com"));
}

#[test]
fn explicit_port_must_match() {
    let base_url = BaseUrl::List {
        allowed_hosts: vec!["https://app.example.com:8443".into()],
        fallback: "https://auth.example.com".into(),
    };

    assert!(base_url.is_origin_allowed("https://app.example.com:8443"));
    assert!(!base_url.is_origin_allowed("https://app.example.com"));
    assert!(!base_url.is_origin_allowed("https://app.example.com:9443"));
}
