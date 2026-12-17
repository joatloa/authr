# authr_oauth

OAuth 2.0 and OpenID Connect building blocks for [Authr](https://github.com/joatloa/authr). It can be used on its own when an application needs the protocol clients and provider abstractions without the rest of Authr; `authr_plugins` composes it for social sign-in.

- **`oauth2`**: `OAuth2Client` (authorization URL with PKCE, code exchange, token refresh, user info), the `OAuthProvider` trait, `SocialProviders`, and a built-in `GoogleProvider`.
- **`oidc`**: `OidcClient` with discovery, ID-token validation, identity extraction and RP-initiated logout.

To support another provider, implement `OAuthProvider` (endpoints, scopes, client credentials, user-info mapping) and optionally return an `OidcConfig` so OIDC discovery and ID-token validation are used.
