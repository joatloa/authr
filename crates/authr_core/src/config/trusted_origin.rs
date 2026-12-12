use url::Url;

/// Additional origins trusted by Authr for browser requests and callbacks.
///
/// Origins configured through `BaseUrl` are trusted automatically.
/// This type configures additional trusted origins.
#[derive(Debug, Clone, Default)]
pub struct TrustedOrigins {
    pub origins: Vec<String>,
}

impl TrustedOrigins {
    pub fn new<I, S>(origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        origins.into_iter().collect()
    }

    /// Checks whether an HTTP(S) origin matches a configured trusted origin.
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
    /// Safe relative paths are accepted. Absolute URLs must match a configured
    /// trusted origin.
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
    fn from_iter<T: IntoIterator<Item = S>>(iter: T) -> Self {
        Self {
            origins: iter.into_iter().map(Into::into).collect(),
        }
    }
}
