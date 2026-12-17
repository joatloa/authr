use url::{ParseError, Url};

/// How Authr determines the public host used in generated URLs.
///
/// `BaseUrl` controls both the canonical URL used when constructing links and
/// which request origins are considered trusted. Use [`Link`](Self::Link) for
/// a single fixed public URL, or [`List`](Self::List) when an application is
/// served from more than one allowed host. A `Vec`/iterator of strings can be
/// collected into `BaseUrl`; the first entry becomes the fallback and all
/// entries are allowed.
#[derive(Debug, Clone)]
pub enum BaseUrl {
    /// Uses a fixed URL for the Authr instance.
    ///
    /// `host` is a full `http` or `https` URL. Its origin is always trusted and
    /// it is always returned by [`resolve`](Self::resolve), regardless of the
    /// request's host and scheme. Credentials and non-HTTP schemes are
    /// rejected by [`validate`](Self::validate).
    Link {
        /// Full canonical `http` or `https` URL for the instance.
        host: String,
    },

    /// Allows Authr to operate across multiple domains.
    ///
    /// `fallback` is the canonical URL returned when the request host cannot
    /// be matched. `allowed_hosts` lists additional accepted hosts; entries
    /// may be full `http`/`https` URLs or bare host names. Bare host names
    /// without a scheme are interpreted as `https` origins for parsing, but
    /// matching follows the port rules described on [`resolve`](Self::resolve).
    List {
        /// Additional hosts or HTTP(S) URLs accepted as request origins.
        allowed_hosts: Vec<String>,
        /// Canonical URL used when no allowed request origin can be resolved.
        fallback: String,
    },
}

impl BaseUrl {
    // ----- URL Resolution

    /// Resolves the URL used for request-specific links.
    ///
    /// `Link` always returns its configured canonical URL. `List` uses the
    /// request `host` and `scheme` only when both are present, `scheme` is
    /// exactly `http` or `https`, the constructed URL is a valid HTTP(S) URL
    /// without credentials, and its origin matches either an allowed host
    /// entry or the fallback entry. In every other case it returns the
    /// configured fallback URL.
    ///
    /// Entry matching for [`List`](Self::List) works as follows:
    ///
    /// - An entry containing `://` must match the origin's host, scheme, and
    ///   effective port (explicit or default).
    /// - A bare host entry with an explicit port must match the origin's host
    ///   and effective port; the scheme is not compared.
    /// - A bare host entry without a port matches only origins without an
    ///   explicit port (`origin.port() == None`), allowing either HTTP or
    ///   HTTPS on its default port.
    ///
    /// # Errors
    ///
    /// Returns a URL [`ParseError`] only when the configured canonical (or
    /// fallback) URL cannot be parsed. Malformed request-derived URLs fall back
    /// to that configured URL instead of returning an error. Validation through
    /// [`validate`](Self::validate) catches malformed configured URLs during
    /// [`Authr::build`](crate::Authr::build).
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
    /// The value must parse as a valid HTTP(S) URL with a host and no
    /// credentials. Paths, query strings, and fragments are permitted; the
    /// URL's origin must match a configured entry using the same matching
    /// rules as [`resolve`](Self::resolve). Returns `false` when parsing fails
    /// or no entry matches.
    pub fn is_allowed(&self, value: &str) -> bool {
        let Ok(url) = Url::parse(value) else {
            return false;
        };

        Self::is_valid_http_url(&url) && self.matches_allowed_origin(&url)
    }

    /// Checks whether an HTTP Origin header matches a configured origin.
    ///
    /// Unlike [`is_allowed`](Self::is_allowed), this requires a strict origin:
    /// the parsed HTTP(S) URL must have no credentials, path `/`, and no query
    /// string or fragment. The origin is then compared against every configured
    /// entry using the matching rules described on [`resolve`](Self::resolve).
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

    /// Validates the configured URL and allowed-host entries.
    ///
    /// The canonical (or fallback) URL must parse and be a valid HTTP(S) URL
    /// with a host and without credentials. For
    /// [`List`](Self::List), each entry in `allowed_hosts` is parsed directly
    /// when it contains `://`, or with an `https://` prefix otherwise; each
    /// must be a valid HTTP(S) URL with no credentials, path `/`, and no query
    /// or fragment.
    ///
    /// # Errors
    ///
    /// Returns a static description of the first invalid URL or entry.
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

    /// Parses the canonical URL for the active variant.
    fn fallback_url(&self) -> Result<Url, ParseError> {
        Url::parse(match self {
            Self::Link { host } => host,
            Self::List { fallback, .. } => fallback,
        })
    }

    /// Returns whether `origin` matches any configured entry.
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

    /// Matches an origin against one configured entry, honoring bare-host
    /// port and scheme rules.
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

    /// Returns whether `url` is an HTTP(S) URL with a host and no credentials.
    fn is_valid_http_url(url: &Url) -> bool {
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
    }

    /// Compares hosts after URL normalization.
    fn hosts_match(first: &Url, second: &Url) -> bool {
        first.host() == second.host()
    }

    /// Detects whether a configured entry explicitly specifies a numeric port,
    /// including bracketed IPv6 authorities.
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
    /// Collects host entries into a [`List`](Self::List) policy.
    ///
    /// The first item becomes the fallback and the complete iterator, in
    /// order, populates `allowed_hosts`.
    ///
    /// # Panics
    ///
    /// Panics if the iterator is empty, because a `BaseUrl` requires at least
    /// one host to use as its canonical fallback.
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
    /// Converts a single URL string into a fixed [`Link`](Self::Link) policy.
    fn from(host: S) -> Self {
        Self::Link { host: host.into() }
    }
}
