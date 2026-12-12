use url::{ParseError, Url};

/// How Authr determines the public host used in generated URLs.
#[derive(Debug, Clone)]
pub enum BaseUrl {
    /// Uses a fixed URL for the Authr instance.
    Link { host: String },

    /// Allows Authr to operate across multiple domains.
    List {
        allowed_hosts: Vec<String>,
        fallback: String,
    },
}

impl BaseUrl {
    // ----- URL Resolution

    /// Resolves the URL used for request-specific links.
    ///
    /// `Link` always uses its configured canonical URL.
    /// `List` uses the request origin only when it is allowed.
    pub fn resolve(&self, host: Option<&str>, scheme: Option<&str>) -> Result<Url, ParseError> {
        let Self::List { .. } = self else {
            return self.fallback_url();
        };

        let (Some(host), Some(scheme)) = (host, scheme) else {
            return self.fallback_url();
        };

        if !matches!(scheme, "http" | "https") {
            return self.fallback_url();
        }

        let Ok(url) = Url::parse(&format!("{scheme}://{host}")) else {
            return self.fallback_url();
        };

        if !Self::is_valid_http_url(&url) || !self.matches_allowed_origin(&url) {
            return self.fallback_url();
        }

        Ok(url)
    }

    /// Checks whether a callback URL belongs to a configured host.
    ///
    /// Paths and query parameters are permitted, but credentials and
    /// unsupported schemes are rejected.
    pub fn is_allowed(&self, value: &str) -> bool {
        let Ok(url) = Url::parse(value) else {
            return false;
        };

        Self::is_valid_http_url(&url) && self.matches_allowed_origin(&url)
    }

    /// Checks whether an HTTP Origin header matches a configured origin.
    ///
    /// Unlike `is_allowed`, this rejects paths, queries, and fragments.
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

        self.matches_allowed_origin(&url)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        // Validate the configured canonical URL.
        let url = self.fallback_url().map_err(|_| "base URL is invalid")?;

        if !Self::is_valid_http_url(&url) {
            return Err("base URL must be a valid HTTP or HTTPS URL");
        }

        if let Self::List { allowed_hosts, .. } = self {
            for host in allowed_hosts {
                let configured = if host.contains("://") {
                    Url::parse(host)
                } else {
                    Url::parse(&format!("https://{host}"))
                }
                .map_err(|_| "allowed host is invalid")?;

                if !Self::is_valid_http_url(&configured)
                    || configured.path() != "/"
                    || configured.query().is_some()
                    || configured.fragment().is_some()
                {
                    return Err("allowed host must be a valid HTTP or HTTPS origin");
                }
            }
        }

        Ok(())
    }

    // ----- Internal Helpers

    fn fallback_url(&self) -> Result<Url, ParseError> {
        Url::parse(match self {
            Self::Link { host } => host,
            Self::List { fallback, .. } => fallback,
        })
    }

    fn matches_allowed_origin(&self, origin: &Url) -> bool {
        match self {
            Self::Link { host } => Self::origin_matches_entry(origin, host),

            Self::List {
                allowed_hosts,
                fallback,
            } => allowed_hosts
                .iter()
                .chain(std::iter::once(fallback))
                .any(|entry| Self::origin_matches_entry(origin, entry)),
        }
    }

    fn origin_matches_entry(origin: &Url, entry: &str) -> bool {
        let configured = if entry.contains("://") {
            Url::parse(entry).ok()
        } else {
            Url::parse(&format!("https://{entry}")).ok()
        };

        let Some(configured) = configured else {
            return false;
        };

        if !Self::is_valid_http_url(&configured) {
            return false;
        }

        if !Self::hosts_match(origin, &configured) {
            return false;
        }

        if entry.contains("://") {
            // Full URL entries must match scheme and effective port.
            origin.scheme() == configured.scheme()
                && origin.port_or_known_default() == configured.port_or_known_default()
        } else if Self::has_explicit_port(entry) {
            // Bare host entries with an explicit port must match that port.
            origin.port_or_known_default() == configured.port_or_known_default()
        } else {
            // Bare host entries without a port only trust default ports.
            origin.port().is_none()
        }
    }

    fn is_valid_http_url(url: &Url) -> bool {
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    }

    fn hosts_match(first: &Url, second: &Url) -> bool {
        first.host() == second.host()
    }

    fn has_explicit_port(value: &str) -> bool {
        let authority = value
            .split_once("://")
            .map_or(value, |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or("");

        let authority = authority.rsplit('@').next().unwrap_or("");

        if authority.starts_with('[') {
            authority
                .split_once(']')
                .and_then(|(_, rest)| rest.strip_prefix(':'))
                .and_then(|port| port.parse::<u16>().ok())
                .is_some()
        } else {
            authority
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok())
                .is_some()
        }
    }
}

// -------------------- Conversions --------------------

impl<S> FromIterator<S> for BaseUrl
where
    S: Into<String>,
{
    fn from_iter<T: IntoIterator<Item = S>>(iter: T) -> Self {
        let mut hosts = iter.into_iter().map(Into::into);
        let fallback = hosts.next().expect("BaseUrl requires at least one host");

        Self::List {
            allowed_hosts: std::iter::once(fallback.clone()).chain(hosts).collect(),
            fallback,
        }
    }
}

impl<S> From<S> for BaseUrl
where
    S: Into<String>,
{
    fn from(host: S) -> Self {
        Self::Link { host: host.into() }
    }
}
