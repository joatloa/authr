# `authr_core`

Core infrastructure for Authr.

Core owns global configuration, the shared `AuthrDatabase<T>` wrapper and its plugin extensions, the shared UniRoute router, plugin registration, and initialization. Plugins receive the global configuration, database wrapper, and mutable access to the shared router through `PluginContext`.

Authentication-specific configuration, persistence contracts, and HTTP behavior are provided by `authr_plugins::auth`. Core does not depend on Diesel or a particular database backend.

See the [root README](https://github.com/joatloa/authr/blob/main/README.md) for more information.
