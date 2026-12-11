# `authr_http`

Backend-independent HTTP integration for Authr, implemented with [Uniroute](https://github.com/joatloa/uniroute). The crate exposes the HTTP API, handlers, cookies, middleware, and request utilities using shared runtime behavior from `authr_core`.

Create a router from an initialized context:

```rust,ignore
let router = authr_http::router::create_router(context);
```

Host the router with any server supported by Uniroute's adapters. For example, an Actix application can register `uniroute::adapters::actix_adapter::handler` as its default service and provide the router through Actix application data. Server lifecycle and backend-specific settings remain with the host application.

See the [root README](https://github.com/joatloa/authr/blob/main/README.md) for more information.
