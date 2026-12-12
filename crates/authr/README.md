# authr

Plugin-based authentication for Rust: email/password, OAuth 2.0 / OpenID Connect, sessions and account management, served as HTTP routes through [Uniroute](https://crates.io/crates/uniroute) and stored with [SQLx](https://crates.io/crates/sqlx).

This is the facade crate. It re-exports:

- `authr::core` (`authr_core`): the `Authr` builder, configuration, plugin trait and security middleware.
- `authr::plugins` (`authr_plugins`): the auth plugin and database layer.
- `authr::oauth` (`authr_oauth`): OAuth 2.0 / OIDC, behind the `oauth` feature.

```toml
[dependencies]
authr = "0.1"
```

| Feature | Effect |
| --- | --- |
| `sqlite` (default) | SQLite backend |
| `postgres` | PostgreSQL backend |
| `mysql` | MySQL / MariaDB backend |
| `oauth` | Re-export `authr_oauth` as `authr::oauth` |

Disable default features to use a different backend:

```toml
authr = { version = "0.1", default-features = false, features = ["postgres"] }
```

Quick start, configuration, the endpoint list and security notes are in the [project README](https://github.com/joatloa/authr#readme).
