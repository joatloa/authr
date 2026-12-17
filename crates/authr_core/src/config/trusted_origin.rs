use url::Url;

/// Additional origins trusted by Authr for browser requests and callbacks.
///
/// Origins configured through [`BaseUrl`](super::BaseUrl) are trusted
/// automatically. This type configures additional trusted origins, such as a
/// separate browser frontend served from another origin.
///
/// Entries are stored as supplied and are checked strictly when matching:
/// each configured origin must be an `http` or `https` URL with a host, no
/// credentials, path `/`, and no query string or fragment. Configured entries
/// are not validated until [`validate`](Self::validate) is called (normally by
/// [`AuthrConfig::validate`](super::AuthrConfig::validate)).
#[derive(Debug, Clone, Default)]
pub struct TrustedOrigins {
    /// Raw origin strings configured by the application.
    pub origins: Vec<String>,
}

impl TrustedOrigins {
    /// Creates a collection from anything convertible into `String`.
    ///
    /// Entries are collected in iterator order without deduplication or
    /// validation. Call [`validate`](Self::validate) before relying on them.
    pub fn new<I, S>(origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        origins.into_iter().collect()
    }

    /// Checks whether an HTTP(S) origin matches a configured trusted origin.
    ///
    /// The input must parse as an `http` or `https` URL with a host, no
    /// credentials, path `/`, and no query string or fragment. The comparison
    /// uses the URL's normalized origin tuple, so scheme, host, and port must
    /// all match. Invalid or malformed configured entries never match.
    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        let Ok(url) = Url::parse(origin) else {
            return false;
        };

        if !Self::is_valid_http_url(&url)
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }

        self.origins
            .iter()
            .any(|configured| Self::origin_matches(&url, configured))
    }

    /// Checks whether a callback URL is trusted.
    ///
    /// Relative values beginning with `/` are accepted when they are safe
    /// relative paths: the value must start with `/`, must not start with
    /// `//`, must not contain `\` or control characters, and must resolve
    /// under the same placeholder origin. This check does not depend on the
    /// configured origin list.
    ///
    /// Absolute values must parse as a valid HTTP(S) URL with a host and no
    /// credentials; the URL's origin must match a configured trusted origin.
    /// Paths, query strings, and fragments are allowed on absolute callbacks.
    pub fn is_callback_allowed(&self, callback: &str) -> bool {
        if callback.starts_with('/') {
            return Self::is_safe_relative_path(callback);
        }

        let Ok(url) = Url::parse(callback) else {
            return false;
        };

        Self::is_valid_http_url(&url) && self.is_origin_allowed(&url.origin().ascii_serialization())
    }

    /// Validates all configured trusted origins.
    ///
    /// Every entry must parse as an HTTP(S) URL with a host and without
    /// credentials, with path `/` and no query string or fragment.
    ///
    /// # Errors
    ///
    /// Returns a static message describing the first invalid entry.
    pub fn validate(&self) -> Result<(), &'static str> {
        for origin in &self.origins {
            let Ok(url) = Url::parse(origin) else {
                return Err("trusted origin is invalid");
            };

            if !Self::is_valid_http_url(&url)
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err("trusted origin must be an HTTP or HTTPS origin without a path");
            }
        }

        Ok(())
    }

    // ----- Internal Helpers

    /// Compares a parsed origin against one configured origin string.
    fn origin_matches(origin: &Url, configured: &str) -> bool {
        let Ok(configured) = Url::parse(configured) else {
            return false;
        };

        Self::is_valid_http_url(&configured)
            && configured.path() == "/"
            && configured.query().is_none()
            && configured.fragment().is_none()
            && origin.origin() == configured.origin()
    }

    /// Checks that a relative callback path stays on the same placeholder
    /// origin and cannot escape via scheme-relative or backslash syntax.
    fn is_safe_relative_path(value: &str) -> bool {
        if !value.starts_with('/')
            || value.starts_with("//")
            || value.contains('\\')
            || value.chars().any(char::is_control)
        {
            return false;
        }

        let Ok(base) = Url::parse("https://authr.invalid") else {
            return false;
        };

        let Ok(resolved) = base.join(value) else {
            return false;
        };

        resolved.origin() == base.origin()
    }

    /// Returns whether `url` is an HTTP(S) URL with a host and no credentials.
    fn is_valid_http_url(url: &Url) -> bool {
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    }
}

impl<S> FromIterator<S> for TrustedOrigins
where
    S: Into<String>,
{
    /// Collects origin strings without validation or deduplication.
    fn from_iter<T: IntoIterator<Item = S>>(iter: T) -> Self {
        Self {
            origins: iter.into_iter().map(Into::into).collect(),
        }
    }
}
