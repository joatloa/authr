# authr_core

Core infrastructure for [Authr](https://github.com/joatloa/authr).

This crate provides the internal infrastructure and extension points used by Authr and its plugins. It also serves as a reference for developers interested in creating their own plugins.

Most applications and plugin developers should use the [`authr`](https://crates.io/crates/authr) facade crate instead, which re-exports the public APIs from `authr_core`.

For plugin development guidance, see the [Authr documentation](https://github.com/joatloa/authr) and the existing implementations in [`authr_plugins`](https://crates.io/crates/authr_plugins).
