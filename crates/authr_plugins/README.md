# authr_plugins

Plugins for [Authr](https://github.com/joatloa/authr). Currently one: **`auth`**.

The `auth` plugin registers Authr's authentication routes on the shared router and manages its own schema:

- Email/password sign-up and sign-in, email verification, password reset and email change.
- Social sign-in (OAuth 2.0 and OIDC) with account linking.
- Sessions: cookie-based, rolling refresh, freshness checks, revoke one/all/others.
- Profile updates and account deletion.
- SQLx persistence with embedded migrations for MySQL, PostgreSQL and SQLite.

```toml
[dependencies]
authr_plugins = "0.1"                                                   # SQLite (default)
# authr_plugins = { version = "0.1", default-features = false, features = ["postgres"] }
```

```rust
use authr_plugins::{auth::{AuthPlugin, AuthPluginConfig}, common::create_pool};

let pool = create_pool("sqlite://authr.db?mode=rwc").await?;
let plugin = AuthPlugin::new(AuthPluginConfig::default());
// Register with `authr_core::Authr::new().database(Arc::new(pool)).plugin(plugin)`.
```

Features: `sqlite` (default), `postgres`, `mysql`. `create_pool` returns an error if the URL's backend feature is not enabled.

Migrations are applied when the plugin initializes. They are tracked in SQLx's standard `_sqlx_migrations` table, so if your application also runs its own SQLx migrations in the same database, give Authr a separate database or schema.

Applications usually use this through [`authr`](https://crates.io/crates/authr). The [project README](https://github.com/joatloa/authr#readme) documents configuration and every endpoint.
