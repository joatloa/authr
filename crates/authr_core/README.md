# authr_core

Core infrastructure for [Authr](https://github.com/joatloa/authr).

This crate provides the internal infrastructure and extension points used by Authr and its plugins. It also serves as a reference for developers interested in creating their own plugins.

## Cryptography

All internal cryptographic operations are routed through `authr_core::crypto::AuthrCrypto`. Defaults preserve Authr's stored formats:

- Argon2id password hashing and verification (`19 MiB`, two iterations, one lane);
- HMAC-SHA256 session-token and verification-identifier hashes using separate HKDF-SHA256 subkeys derived from the application secret by `AuthrCrypto`;
- ChaCha20-Poly1305 encryption with the `enc:v1:` prefix and `authr:encryption:v1` associated data.

Configure overrides through the `Authr::crypto` builder method using `AuthrCryptoConfig`. Each operation with an inverse is an atomic pair: `password` (async closures), `session_token`, `verification_identifier`, and `encryption`. Both closures in a pair are required, each pair is independent, and omitted pairs keep their defaults. Closures must be `Send + Sync + 'static` and are shared by cloned routers and async handlers.

```rust
use authr_core::{
    Authr,
    crypto::{AuthrCryptoConfig, AuthrCryptoError},
};

let builder = Authr::<()>::new().crypto(
    AuthrCryptoConfig::new()
        .password(
            |password: String| async move {
                // Replace with your password hashing implementation.
                Ok::<_, AuthrCryptoError>(format!("custom-password:{password}"))
            },
            |password: String, hash: String| async move {
                // Replace with your password verification implementation.
                Ok(hash == format!("custom-password:{password}"))
            },
        )
        .session_token(
            |token| Ok(format!("custom-session:{token}")),
            |token, hash| Ok(hash == format!("custom-session:{token}")),
        )
        .verification_identifier(
            |identifier| Ok(format!("custom-identifier:{identifier}")),
            |identifier, hash| Ok(hash == format!("custom-identifier:{identifier}")),
        )
        .encryption(
            |plaintext| Ok(format!("custom-cipher:{plaintext}")),
            |ciphertext| {
                ciphertext
                    .strip_prefix("custom-cipher:")
                    .map(str::to_owned)
                    .ok_or(AuthrCryptoError::InvalidCiphertext)
            },
        ),
);
```

Custom formats must match their paired verifier/decryptor. Changing password hashing or encryption does not migrate stored data: existing Argon2id hashes remain verifiable and existing `enc:v1:` ciphertexts remain decryptable under the defaults with the same secret, but a custom verifier must accept legacy stored hashes and a custom decryptor must accept legacy ciphertexts (or records must be migrated). Changing token hashing or the application secret invalidates existing stored token and verification-identifier hashes.

For plugin development guidance, see the [Authr documentation](https://github.com/joatloa/authr) and the existing implementations in [`authr_plugins`](https://crates.io/crates/authr_plugins).
