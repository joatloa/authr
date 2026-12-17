# authr

Plugin-based authentication for Rust served as HTTP routes through [Uniroute](https://crates.io/crates/uniroute) and stored with [SQLx](https://crates.io/crates/sqlx).

This is the facade crate for applications integrating Authr. It also re-exports the public APIs of the lower-level crates for custom integrations and plugin authors:

- `authr::core` (`authr_core`): the `Authr` builder, configuration, plugin trait and security middleware.
- `authr::plugins` (`authr_plugins`): the auth plugin and database layer.
- `authr::oauth` (`authr_oauth`): OAuth 2.0 / OIDC, behind the `oauth` feature.

### Features

| Feature | Effect |
| --- | --- |
| `sqlite` (default) | SQLite backend |
| `postgres` | PostgreSQL backend |
| `mysql` | MySQL / MariaDB backend |
| `oauth` | Re-export `authr_oauth` as `authr::oauth` |
