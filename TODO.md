# TODO

This document tracks outstanding implementation tasks and planned improvements for Authr.

- **TODOs** describe known issues or concrete work that needs to be completed.
- **Roadmap** describes larger features and future improvements that have not necessarily been scheduled.

---

# Current TODOs

## F-06 — Prevent partial success in multi-step mutations

**Severity:** Medium  
**Confidence:** High

### Tasks

- [ ] **`change_password`:** Make the password update and optional session revocation consistent. If session deletion fails after the password has changed, handle the failure explicitly and preserve the intended security guarantee.
- [ ] **`reset_password`:** Make reset-token consumption and credential updates atomic within a database transaction. Prevent concurrent requests from successfully using the same token.
- [ ] **`verify_email`:** Coordinate token validation, consumption, and user updates atomically. Avoid consuming tokens that are expired, invalid, or bound to mismatched user/email state, without introducing a read-then-consume race.
- [ ] **OAuth callback:** Preserve one-time transaction consumption to prevent replay. Ensure browser-binding cookies are cleared consistently on all terminal error paths, including missing authorization codes or provider clients.
- [ ] **OAuth callback:** Document that transient provider failures consume the transaction and require the user to restart authorization.
- [ ] **`change_email`:** Document the behavior of `update_without_verification`. When enabled, the new email may be persisted even if subsequent verification URL construction or email delivery fails. Keep this option disabled by default and recommend leaving it disabled.

### Relevant files

- `crates/authr_plugins/src/auth/handlers/password/change_password.rs`
- `crates/authr_plugins/src/auth/handlers/password/reset_password.rs`
- `crates/authr_plugins/src/auth/handlers/email/verify_email.rs`
- `crates/authr_plugins/src/auth/handlers/auth/callback.rs`

---

## F-10 — Rate limiting is proxy-blind and per-process

**Severity:** Medium  
**Confidence:** High

### Current limitations

- [ ] Document that rate limits are keyed by peer IP and path.
- [ ] Document that forwarded client-IP headers are not currently trusted or parsed.
- [ ] Document that counters are stored in memory per limiter instance.
- [ ] Document that multiple application instances maintain independent rate-limit counters.

### Tasks

- [ ] **Trusted-proxy support:** Introduce an explicit trusted-proxy allowlist.
- [ ] **Trusted-proxy support:** Only honor `Forwarded` or `X-Forwarded-For` when the immediate peer is trusted.
- [ ] **Shared storage:** Introduce a storage abstraction for rate-limit counters.
- [ ] **Shared storage:** Support shared storage for multi-instance deployments.
- [ ] **Built-in rules:** Review rate-limit defaults for password reset completion, set-password, account deletion, account linking/unlinking, and token retrieval.

---

# Roadmap

## R-01 — Runtime schema definition and validation crate

**Goal:** Create a reusable crate that allows applications to define, inspect, and validate schemas dynamically at runtime.

### Research and design

- [ ] Research existing Rust crates and approaches for runtime-defined schemas.
- [ ] Define the schema representation and supported data types.
- [ ] Consider schema composition and reusable definitions.
- [ ] Evaluate JSON Schema compatibility and potential interoperability.

### Implementation

- [ ] Support defining schemas programmatically at runtime.
- [ ] Support nested objects, arrays, optional fields, and constraints.
- [ ] Implement runtime validation of values against defined schemas.
- [ ] Provide structured validation errors, including field paths and failure reasons.
- [ ] Support serializing and deserializing schema definitions.

### Quality and documentation

- [ ] Add comprehensive unit and integration tests.
- [ ] Document the public API and usage examples.

### Potential use cases in Authr

- Runtime-defined user fields.
- Custom user metadata.
- Plugin-defined configuration.
- Dynamic validation of application-specific data.
- Extensible schemas without requiring compile-time Rust types.

---

## R-02 — Expanded OAuth/OIDC provider support

**Goal:** Expand the selection of built-in social identity providers.

- [ ] Research additional OAuth 2.0 and OpenID Connect providers.
- [ ] Evaluate provider-specific requirements and interoperability.
- [ ] Add built-in providers beyond Google.
- [ ] Add tests and documentation for each supported provider.

---

## R-03 — Rate limiting improvements

**Goal:** Support secure rate limiting in reverse-proxy and multi-instance deployments.

### Trusted-proxy support

- [ ] Introduce explicit trusted-proxy configuration.
- [ ] Only honor `Forwarded` or `X-Forwarded-For` when the immediate peer is trusted.
- [ ] Define and document how client IP addresses are resolved through trusted proxy chains.

### Shared storage

- [ ] Introduce a storage abstraction for rate-limit counters.
- [ ] Support shared rate-limit storage for multi-instance deployments.
- [ ] Define behavior when the shared storage is unavailable.

### Rate-limit policies

- [ ] Review built-in rate-limit rules for password reset completion, set-password, account deletion, account linking/unlinking, and token retrieval.
- [ ] Document recommended rate-limit configurations for production deployments.
