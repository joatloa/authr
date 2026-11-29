# `authr_database`

Database adapters implementing the `AuthDatabase` contract from `authr_core`.

## Backends

- **redb** — in-memory backend intended for development, tests, and benchmarks. Its data is volatile and is lost when the database is dropped.
- **Diesel** — SQL backend support for MySQL, PostgreSQL, and SQLite, enabled through backend-specific Cargo features. The adapter runs pending Authr migrations during initialization.

See the [root README](https://github.com/joatloa/authr/blob/main/README.md) for more information.
