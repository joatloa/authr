# Authr — Verified Security, API & Architecture Audit

**Review date:** 2026-12-15  
**Reviewed archive:** `authr(1).zip`  
**Archive SHA-256:** `20a8a8f877fe533d3d738dd47699d2c661863898582b2c67bf2dc2364d8b16e9`  
**Repository areas:** `crates/authr_plugins`, `crates/authr_core`, `crates/authr_oauth`, migrations, and the integration-test tree.

> This document re-checks the findings in `AUDIT.md` against the source in the supplied archive. It is a static code review, not a penetration-test report. No implementation code was changed.

---

## 1. Executive summary

The project has a sound security foundation: Argon2id password hashing is moved to `spawn_blocking`; session and verification identifiers are HMAC-hashed before storage; OAuth credentials and verification values are encrypted at rest; SQL operations are parameterized; session cookies are `HttpOnly`, `Secure`, and `SameSite=Lax`; and OAuth authorization uses PKCE, random state, and a browser-binding cookie.

The re-check confirms several real issues, but also found claims in the previous audit that were stale or overstated. The most important verified concerns are:

1. **OIDC configuration is not used by the social sign-in flow.** Sign-in always uses the generic OAuth2 code-exchange and user-info path. The OIDC client, nonce, and ID-token validation are used in account linking, not sign-in. This is a protocol-validation gap; the reviewed code does not demonstrate a direct authentication bypass.
2. **Email verification is a state-changing GET.** It consumes the token and updates account state on a GET request. With the optional `email_verification.auto_sign_in = true`, it can also set a new session cookie for the verified account, even when the browser already has a session for another account.
3. **Account linking fails when `fresh_age = 0`.** Zero is documented and accepted as “freshness disabled” by the general helper, but `validate_link_session` still rejects ordinary sessions.
4. **An email-change verification flow leaves an unverified user unverified.** The email is updated, but `email_verified` is not set to `true` in that branch.
5. **Several multi-step operations are not atomic.** In particular, reset-password token consumption and the password update are separate operations; password change and optional session revocation are also separate.
6. **Prior reset, verification, and deletion tokens are not invalidated when new tokens are issued.** Multiple links can remain usable until expiry or individual consumption.
7. **Account unlinking has a check-then-delete race.** Concurrent requests can both pass the “not the last account” check and remove every account.
8. **Auth responses lack explicit cache/referrer protections in this repository.** Raw session/provider tokens are also returned in JSON, and some one-time tokens are carried in URLs.
9. **Rate limiting is based only on the socket peer IP and is in-memory.** Behind a reverse proxy, clients may share a single rate-limit bucket; several sensitive routes receive only the default 100 requests per 10 seconds.
10. **API error and OpenAPI contracts drift between handlers and middleware.** Some status mappings and response shapes are inconsistent or misleading.

**Severity conclusion:** No Critical issue or unconditional High-severity exploit was established by this static pass. The email-verification session-swap issue becomes High risk when `auto_sign_in` is enabled. The OIDC issue is retained as Medium rather than High because the current code does obtain identity from the configured provider's user-info endpoint using the exchanged access token; the absence of ID-token validation is a standards/security-control gap, but the reviewed source does not prove an authentication bypass.

---

## 2. Scope and verification method

### Reviewed paths

The re-check followed the previously reported findings through the relevant handlers and supporting code, including:

- Auth and OAuth: `auth/sign_in_email.rs`, `auth/sign_up_email.rs`, `auth/sign_in_social.rs`, `auth/callback.rs`, `auth/sign_out.rs`.
- Email and password: `email/change_email.rs`, `email/send_verification_email.rs`, `email/verify_email.rs`, `password/{change_password,request_password_reset,reset_password,reset_password_callback,set_password,verify_password}.rs`.
- Account, session, and user: account linking/unlinking and token handlers; session utilities and handlers; user update and deletion handlers.
- Supporting code: endpoint registration and `protected_endpoint!`, session middleware, CSRF and rate-limit middleware, configuration validation, OAuth/OIDC clients, database operations, migrations, token/secret helpers, and relevant tests.

The review also checked the specific counterexamples that affect the previous audit's conclusions, particularly `update_user` validation and the ordering of route middleware versus handler-level feature checks.

### Validation performed

| Check | Result |
|---|---|
| ZIP archive integrity (`unzip -t`) | Passed; no corrupt entries reported. |
| Source inspection | Completed for the reported finding locations and relevant call paths. |
| `cargo test --workspace --no-run` | Not run: `cargo` is not installed in the environment (`cargo: command not found`). |
| Runtime tests / live OAuth or OIDC provider tests | Not performed. |
| Dependency vulnerability scan | Not performed. |
| Deployment review (proxy, TLS termination, shared cache, mail provider) | Not performed. |

**Test-coverage caveat:** 15 integration-test source files in the supplied archive are empty. They cover email (`change_email`, `send_verification_email`, `verify_email`), password (`change_password`, `request_password_reset`, `reset_password`, `reset_password_callback`, `set_password`, `verify_password`), session (`list_sessions`, `revoke_other_sessions`, `revoke_session`, `revoke_sessions`), and user deletion (`delete_user`, `delete_user_callback`). Consequently, those flows have no tests in those files in this snapshot. This does not prove that no tests exist elsewhere, but it does leave the listed flows without the expected handler-specific integration coverage here.

---

## 3. Verified findings

Severity labels describe the code-level risk, not a tested exploit. “Conditional” means the behavior requires a particular configuration or deployment.

### 3.1 Authentication and account integrity

#### F-01 — Social sign-in ignores the configured OIDC client

**Severity:** Medium  
**Confidence:** High — behavior directly confirmed in source.

`sign_in_social` obtains the generic OAuth2 client, creates an authorization URL through `authorization_url_with_scopes`, and stores `nonce: None` in the transaction. The sign-in branch of `callback` then uses generic `exchange_code` followed by `get_user_info`. It does not call `OidcClient::exchange_code`, validate an ID token, or persist an ID token. By contrast, the account-link callback uses the OIDC client when a transaction nonce is present and stores the returned ID token.

**Evidence:**
- `crates/authr_plugins/src/auth/handlers/auth/sign_in_social.rs:150-177`
- `crates/authr_plugins/src/auth/handlers/auth/callback.rs:320-355, 379-397, 442-448`
- OIDC account-link path: `crates/authr_plugins/src/auth/handlers/auth/callback.rs:670-749`
- OIDC validation implementation: `crates/authr_oauth/src/oidc/client.rs:157-206`

**Impact:** Providers configured with OIDC do not receive the ID-token signature, issuer, audience, expiry, nonce, and related claim checks on the sign-in path. User identity is instead taken from the provider's user-info response authenticated by the access token. This is a genuine OIDC integration/validation gap, but this review did not establish a direct login bypass from it.

**Recommendation:** When a provider has OIDC configuration, create and persist a nonce, build the OIDC authorization request, and use `OidcClient::exchange_code` in sign-in callback handling. Add a regression test that proves OIDC sign-in carries a nonce and rejects invalid ID-token claims.
