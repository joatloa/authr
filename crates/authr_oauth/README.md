# authr_oauth

OAuth 2.0 and OpenID Connect building blocks for [Authr](https://github.com/joatloa/authr). It can be used on its own.

- **`oauth2`**: `OAuth2Client` (authorization URL with PKCE, code exchange, token refresh, user info), the `OAuthProvider` trait, `SocialProviders`, and a built-in `GoogleProvider`.
- **`oidc`**: `OidcClient` with discovery, ID-token validation, identity extraction and RP-initiated logout.

```toml
[dependencies]
authr_oauth = "0.1"
```

```rust
use std::sync::Arc;
use authr_oauth::{GoogleProvider, OAuth2Client};

let provider = Arc::new(GoogleProvider::new("client-id", "client-secret"));
let client = OAuth2Client::new(provider)?;
```

To support another provider, implement `OAuthProvider` (endpoints, scopes, client credentials, user-info mapping) and optionally return an `OidcConfig` so OIDC discovery and ID-token validation are used.

See the [project README](https://github.com/joatloa/authr#readme) for how this fits into Authr.
