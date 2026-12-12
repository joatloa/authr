# actix-sqlite

Runnable Authr example: Actix Web, an in-memory SQLite database, and a console email sender that prints verification and reset links.

```sh
cargo run -p actix-sqlite
```

Serves on `http://127.0.0.1:8080`, with Authr under `/api/auth` and a plain `/health` route. The in-memory database is lost on restart, and the secret in `main.rs` is for development only.
