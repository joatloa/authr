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

#### F-03 — Account linking fails when session freshness is disabled

**Severity:** Medium  
**Confidence:** High — the zero-value behavior is explicit in the code.

`ensure_fresh_session` treats `fresh_age == 0` as disabled, and configuration validation permits zero. `validate_link_session` does not use that helper or add a zero guard: it tests whether `session.created_at < now - fresh_age`. With zero freshness age, ordinary sessions are rejected as not fresh. Both account-link initiation and callback validation use this helper.

**Evidence:**
- `crates/authr_plugins/src/auth/utils/session.rs:81-103, 114-145`
- `crates/authr_plugins/src/auth/config/security.rs:38-52`
- Callers: `crates/authr_plugins/src/auth/handlers/account/link_social.rs:152-155`; `.../auth/callback.rs:659-663`

**Impact:** Setting the documented “freshness disabled” value breaks account linking.

**Recommendation:** Delegate to `ensure_fresh_session` or explicitly treat zero as disabled in `validate_link_session`. Add a test for account linking with `fresh_age = 0`. As a secondary efficiency improvement, retrieve the requested session directly instead of loading every session for the user and scanning in memory.

### 3.4 Middleware and API contract

#### F-10 — Rate limiting is proxy-blind and per-process

**Severity:** Medium, deployment-dependent  
**Confidence:** High — confirmed in the middleware implementation.

The rate limiter keys by `{peer IP}:{path}` and reads the peer IP from `req.peer_addr()`. It does not parse `Forwarded` or `X-Forwarded-For`, and the counter store is an in-memory `Mutex<HashMap<...>>` owned by the limiter instance. Behind a reverse proxy, requests may all appear to come from the proxy address and share one bucket. Multiple application instances do not share counters.

The default rule is 100 requests per 10 seconds. Built-in stricter rules cover sign-in, sign-up, password/email changes, reset/verification email, email verification, and OAuth callback. Other sensitive paths — for example reset-password completion, set-password, delete-user, link/unlink account, and token retrieval — use the default unless operators add custom rules.

**Evidence:**
- Key and peer IP: `crates/authr_core/src/middleware/rate_limit.rs:66-95, 298-310`
- Built-in rules: `.../rate_limit.rs:138-185`
- Default configuration: `crates/authr_core/src/config/rate_limit.rs:34-42`

**Recommendation:** Support an explicit trusted-proxy allowlist and only accept forwarded client-IP headers from trusted peers. Provide a shared-store interface for multi-instance deployments or document the per-process limitation prominently. Add explicit default rules for sensitive account, password, and token endpoints.

#### F-11 — CSRF checks do not protect state-changing GET endpoints

**Severity:** Medium  
**Confidence:** High — confirmed method handling and GET routes.

The CSRF middleware bypasses GET, HEAD, and OPTIONS. Unsafe methods are origin-validated when cookies, Fetch Metadata, or Origin/Referer headers are present; cross-site navigations are rejected. This is a useful heuristic, but state-changing GET handlers are outside that protection. In this repository, email verification consumes a token and updates the account on GET, and the protected delete-user callback deletes the account on GET after validating its token and authenticated user.

**Evidence:**
- CSRF method bypass and origin checks: `crates/authr_core/src/middleware/csrf.rs:17-69, 139-144`
- Email verification GET: `crates/authr_plugins/src/auth/handlers/email/verify_email.rs:88-107, 141-153, 247-279`
- Delete-user callback route and mutation: `crates/authr_plugins/src/auth/handlers/mod.rs:57-60`; `.../user/delete_user_callback.rs:136-160`

**Recommendation:** Move application state changes to POST confirmation steps. For one-time email links, show a confirmation page first so automated link scanners do not consume the token or execute the action. Consider an explicit CSRF-token/custom-header option for cookie-authenticated unsafe methods.

**Origin allowlist note:** `BaseUrl::List` entries containing only a bare host are scheme-flexible for default ports: the code constructs an HTTPS URL for host parsing but, for a bare host without an explicit port, only checks that the incoming origin has no explicit port. Both HTTP and HTTPS default-port origins can therefore match. Use scheme-qualified entries when HTTPS-only trust is intended. See `crates/authr_core/src/config/base_url.rs:131-160`.

#### F-12 — Error status and API/OpenAPI contracts are inconsistent

**Severity:** Low–Medium  
**Confidence:** High — several direct code/documentation mismatches confirmed.

Examples:

- `SignInEmailError` maps `FeatureDisabled` and `InvalidRequestOrigin` to 500, while the sign-up handler maps corresponding cases to 403 and 400. `sign_in_social` maps `ProviderNotFound` to 400 while account linking maps it to 404.
- `SetPasswordError::FeatureDisabled` has the message “Verify password is disabled”; `PasswordAlreadySet` maps to 500.
- Missing provider access tokens in account-info/refresh handlers map to 401 `InvalidProviderIdentity`, even though the authenticated user may be valid and the problem is stored/upstream token state.
- Handler errors use `{"error": ...}`, while session, CSRF, and rate-limit middleware use `{"message": ...}`.
- `sign_out` returns HTTP 200 with a `Location` header and a JSON body; the OpenAPI entry documents only a 200 response and does not explain the header behavior.
- `verify_email` documents a 200 response without a body schema, while the no-callback handler returns `{status, user}`; callback mode returns an empty 302.
- `delete_user` has two different 200 response body types depending on whether a deletion sender is configured.
- `change_email` returns `{status: true}` when the requested address already exists, rather than the full documented response model.
- OAuth sign-in callback returns a JSON body with a 302 response; the link callback's redirect response has an empty body.
- Sign-in stores scopes with comma separators, but `parse_scopes` splits on whitespace. The API can consequently return multiple scopes as one comma-containing string. This is a real serialization bug; the source does not show that it affects `needs_token_refresh`.

**Evidence:**
- Status mappings: `crates/authr_plugins/src/auth/handlers/auth/sign_in_email.rs:88-104`; `.../auth/sign_up_email.rs:90-106`; `.../auth/sign_in_social.rs:70-82`; `.../account/link_social.rs:70-90`; `.../password/set_password.rs:35-68`
- Middleware body shape: `crates/authr_plugins/src/auth/middleware/session.rs:111-114`; `crates/authr_core/src/middleware/csrf.rs:44-65`; `.../rate_limit.rs:305-310`
- Response schemas/handlers: `crates/authr_plugins/src/auth/handlers/auth/sign_out.rs:65-75, 155-180`; `.../email/verify_email.rs:88-107, 356-373`; `.../user/delete_user.rs:102-115, 274-284`; `.../email/change_email.rs:44-49, 228-241`; `.../auth/callback.rs:539-552, 846-851`
- Scope serialization/parser: `crates/authr_plugins/src/auth/handlers/auth/callback.rs:379-385, 442-448`; `crates/authr_plugins/src/auth/utils/scope.rs:1-16`

**Recommendation:** Define one status/category mapping and one error response shape for handlers and middleware. Align OpenAPI response schemas with actual bodies, headers, cookies, and redirect behavior. Use whitespace-separated scope storage consistently. Add contract tests that compare real responses with documented schemas.

---

## 4. Lower-priority hardening and design notes

These points are valid observations but should not be presented as confirmed account-takeover vulnerabilities:

- **Profile image validation:** `update_user` validates the name using `is_name_valid`, but stores the image string without URL/length validation. `is_name_valid` rejects empty-after-trim values but the handler stores the original, untrimmed string. Evidence: `crates/authr_plugins/src/auth/handlers/user/update_user.rs:113-144`; `.../auth/context.rs:66-68`.
- **Password verification input size:** `verify_password` passes the supplied password to Argon2 without checking the configured maximum length first. It is a protected endpoint, and the configured maximum is a new-password policy; avoid rejecting legitimate existing passwords solely because policy changed, but consider a separate hard input-size bound. Evidence: `crates/authr_plugins/src/auth/handlers/password/verify_password.rs:117-136`; password policy: `.../auth/context.rs:61-65`.
- **OAuth provider errors are reflected:** callback responses include provider `error`/`error_description` values in JSON or redirect query parameters. JSON serialization and URL query encoding are applied, so the earlier “injection” characterization is too strong; the remaining issue is uncontrolled provider-specific diagnostic disclosure and inconsistent client-facing error codes. Evidence: `crates/authr_plugins/src/auth/handlers/auth/callback.rs:310-317, 627-651`.
- **OAuth state namespaces are shared:** sign-in and link transactions both use the `oauth:` prefix, and callback dispatch distinguishes them by the serialized transaction's `link` field. A random-state collision is cryptographically negligible; separate prefixes would improve clarity and future-proofing. Evidence: `crates/authr_plugins/src/auth/handlers/auth/mod.rs:13`; `.../account/mod.rs:15`; `.../auth/callback.rs:871-899`.
- **Session freshness reporting is inconsistent at zero:** `is_session_fresh` returns false for a zero age while `ensure_fresh_session` treats zero as disabled. In the reviewed code, this boolean is used for session retrieval/logging rather than the account-link enforcement path; the consequential breakage is separately recorded in F-03. Evidence: `crates/authr_plugins/src/auth/utils/session.rs:81-103, 194-216`.
- **Session GET refreshes the session:** `get_session` can refresh an existing session on GET. This appears intentional for session maintenance; document/test the behavior and its edge cases rather than classifying it as a CSRF issue. Evidence: `crates/authr_plugins/src/auth/handlers/session/get_session.rs:109-131`.
- **Sign-out intentionally accepts unauthenticated requests:** it reads the session cookie if present, attempts to consume it, clears the cookie, and returns success. Database consume failures are logged and swallowed, which can leave the server-side session valid while the browser believes it is signed out. Evidence: `crates/authr_plugins/src/auth/handlers/auth/sign_out.rs:110-180`.
- **Delete-user verification rows can outlive users:** the verification table has no user foreign key, and the user deletion path does not explicitly delete all verification rows for that user. Expiry/cleanup policy should be documented or implemented. Evidence: `crates/authr_plugins/migrations/auth/sqlite/20261128000000_create_auth_tables.up.sql:45-52`; `crates/authr_plugins/src/auth/handlers/user/delete_user.rs:260-284`.
- **Reset callback does not check the reset feature flag:** it checks whether the token exists and redirects accordingly, while the actual reset endpoint checks the feature. This can reveal token validity if the feature is disabled, although the token is high entropy. Evidence: `crates/authr_plugins/src/auth/handlers/password/reset_password_callback.rs:97-133`; `.../password/reset_password.rs:121-148`.

---

## 5. Corrections to the previous `AUDIT.md`

The following earlier statements should not be carried into a final report as written:

1. **`update_user` does validate names.** It calls `plugin_ctx.is_name_valid`; that validator rejects empty or whitespace-only names. The remaining observation is that the original string is stored without trimming, and the image string has no equivalent validation. The earlier claim that names were not validated and empty-after-trim names were accepted was incorrect.
2. **Feature checks before handler-level session extraction do not expose feature state to unauthenticated callers on protected routes.** These routes are registered with `protected_endpoint!`, which attaches `require_session` before the handler runs. The relevant route registrations are in `crates/authr_plugins/src/auth/handlers/mod.rs:43-66`; the macro is in `crates/authr_plugins/src/common/endpoint.rs:13-17`. The code still has handler-level ordering inconsistencies, but the earlier unauthenticated feature-state disclosure claim was not supported for these routes.
3. **`redirect_to` is not serialized as raw snake_case.** `RequestPasswordResetRequest` uses `#[serde(rename_all = "camelCase")]`, so the wire field is `redirectTo`. There is still naming drift versus the custom `callbackURL` spelling used by other requests, but not the specific snake_case bug previously claimed. See `crates/authr_plugins/src/auth/handlers/password/request_password_reset.rs:25-33`.
4. **The comma-separated OAuth scope bug does not establish a `needs_token_refresh` bug.** It does produce incorrect scope arrays because the shared parser splits on whitespace, but the reviewed `needs_token_refresh` path uses expiry/refresh-token state rather than the stored scope string.
5. **Provider error reflection is not demonstrated code/HTML injection.** Serde JSON serialization and URL query-pair encoding are used. The issue is exposing untrusted provider diagnostics and inconsistent error handling, not a proven injection.
6. **UUIDv4 email-change tokens are not practically brute-forceable.** Their 122 bits of randomness are adequate for this use; using the shared 256-bit generator would improve consistency, not remediate an exploitable weak-token flaw.
7. **The `update_without_verification` email-change branch is an explicit opt-in behavior.** Its side effects on mail/URL failures should be documented, but it should not be described as an unconditional bug without first deciding the intended semantics of that option.

---

## 6. Recommended remediation order

### P0 — Fix functional/security behavior before production reliance

1. Make OIDC sign-in use the OIDC authorization and validated token-exchange path.
2. Convert email verification and delete-user confirmation to explicit POST confirmation; remove session creation/session replacement from verification GET.
3. Fix zero-age handling in `validate_link_session`.
4. Set `email_verified = true` after successful verification of a new email address.
5. Make reset-password token consumption and credential update atomic.

### P1 — Protect account integrity and token lifecycle

6. Make unlink-last-account enforcement atomic under concurrency.
7. Invalidate previous outstanding tokens by user and purpose; invalidate reset tokens after a successful reset.
8. Review email sender failures and sign-up configuration checks to prevent account-existence oracles and partial registration.
9. Add `Cache-Control: no-store` and appropriate referrer policy to auth/token routes; decide whether raw bearer tokens need to be returned in JSON.
10. Add trusted-proxy support and explicit rate-limit rules for sensitive account/password/token endpoints.

### P2 — Normalize contracts and close lower-priority gaps

11. Standardize status mappings and error response bodies across handlers and middleware.
12. Align OpenAPI schemas with actual response bodies, redirect headers, cookies, and status codes.
13. Fix OAuth scope serialization; validate/normalize profile image URLs and display names.
14. Add missing handler tests and failure-injection/concurrency tests. Review session refresh and delete-user verification-row cleanup.

---

## 7. Final limitations

This verification is limited to the source files present in the supplied archive. The archive passed ZIP integrity validation, but no Rust build or test run could be performed because `cargo`/`rustc` are unavailable in the environment. No live OAuth/OIDC provider, SMTP sender, browser/link scanner, reverse proxy, multi-instance deployment, or exploit scenario was exercised. A dependency CVE scan and review of consuming application code were also out of scope.

Treat findings marked configuration- or deployment-dependent accordingly. In particular, the email-verification session-switch behavior requires `email_verification.auto_sign_in = true`; proxy-related rate-limit behavior depends on deployment topology; email-delivery enumeration depends on sender failure semantics; and `update_without_verification` is an explicit configuration choice.
