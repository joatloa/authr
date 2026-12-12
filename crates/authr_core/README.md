# authr_core

Core infrastructure for [Authr](https://github.com/joatloa/authr).

- **`Authr`**: builder that validates configuration, checks for duplicate plugins, wires middleware, initializes plugins and returns a Uniroute `Router`.
- **`AuthrConfig`**: app name, `BaseUrl`, base path, master secret, `RateLimitConfig`, `TrustedOrigins`.
- **`Plugin` / `PluginContext`**: the contract a plugin implements. During `initialize` it receives the global config, the database wrapper and mutable access to the shared router.
- **`AuthrDatabase<P>`**: wraps a connection pool of any type `P`, plus keys derived from the master secret and a type-keyed extension map for plugin data. It does not depend on SQLx or any database driver.
- **`crypto`**: HKDF key derivation, HMAC-SHA256 token hashing, ChaCha20-Poly1305 encryption, Argon2id parameters and secure token generation.
- **`middleware`**: CSRF/origin validation, request-origin resolution, and an in-memory rate limiter.

The ready-made authentication plugin lives in [`authr_plugins`](https://crates.io/crates/authr_plugins).

```toml
[dependencies]
authr_core = "0.1"
```

Most applications should depend on [`authr`](https://crates.io/crates/authr) instead. See the [project README](https://github.com/joatloa/authr#readme) for setup and configuration.
