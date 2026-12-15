## TODO — F-06: Prevent partial success in multi-step mutations

**Severity:** Medium  
**Confidence:** High

- [ ] **`change_password`:** Make the password update and optional session revocation consistent. If session deletion fails after the password has changed, ensure the failure is handled explicitly and the security guarantee is preserved.
- [ ] **`reset_password`:** Make reset-token consumption and credential update atomic within a database transaction. Prevent concurrent requests from successfully using the same token.
- [ ] **`verify_email`:** Coordinate token validation, consumption, and user update atomically. Avoid consuming tokens that are expired, invalid, or bound to mismatched user/email state, without introducing a read-then-consume race.
- [ ] **OAuth callback:** Preserve one-time transaction consumption to prevent replay. Ensure browser-binding cookies are cleared consistently on all terminal error paths, including missing authorization codes or provider clients.
- [ ] **OAuth callback:** Document that transient provider failures consume the transaction and require the user to restart authorization.
- [ ] **`change_email`:** Document the behavior of `update_without_verification`. When enabled, the new email may be persisted even if subsequent verification URL construction or email delivery fails. Keep this option disabled by default/recommended configuration.

**Relevant files:**
- `crates/authr_plugins/src/auth/handlers/password/change_password.rs`
- `crates/authr_plugins/src/auth/handlers/password/reset_password.rs`
- `crates/authr_plugins/src/auth/handlers/email/verify_email.rs`
- `crates/authr_plugins/src/auth/handlers/auth/callback.rs`

## **TODO — Runtime schema definition and validation crate**

**Goal:** Create a reusable crate that allows applications to define, inspect, and validate schemas dynamically at runtime.

- Research existing Rust crates and approaches for runtime-defined schemas.
- Define the schema representation and supported data types.
- Support defining schemas programmatically at runtime.
- Support nested objects, arrays, optional fields, and constraints.
- Implement runtime validation of values against defined schemas.
- Provide structured validation errors, including field paths and failure reasons.
- Support serializing and deserializing schema definitions.
- Consider schema composition and reusable definitions.
- Evaluate JSON Schema compatibility and potential interoperability.
- Add comprehensive unit and integration tests.
- Document the public API and usage examples.

**Potential use cases in Authr:**

- Runtime-defined user fields.
- Custom user metadata.
- Plugin-defined configuration.
- Dynamic validation of application-specific data.
- Extensible schemas without requiring compile-time Rust types.

### F-10 — Rate limiting is proxy-blind and per-process

- [ ] **Document the current limitations**
  - Rate limits are keyed by peer IP and path.
  - Forwarded client-IP headers are not currently trusted or parsed.
  - Counters are stored in memory per limiter instance.
  - Multiple application instances therefore maintain independent rate-limit counters.

- [ ] **Add trusted-proxy support**
  - Introduce an explicit trusted-proxy allowlist.
  - Only honor `Forwarded` or `X-Forwarded-For` when the immediate peer is trusted.

- [ ] **Consider a shared rate-limit store**
  - Introduce a storage abstraction for counters.
  - Support shared storage for multi-instance deployments.

- [ ] **Review built-in rate-limit rules**
  - Consider stricter defaults for password reset completion, set-password, account deletion, account linking/unlinking, and token retrieval.
