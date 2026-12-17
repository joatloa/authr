use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use authr_core::{
    Authr, AuthrConfig, AuthrStore,
    crypto::{AuthrCrypto, AuthrCryptoConfig, AuthrCryptoError},
};

const SECRET: &str = "an-application-secret-of-at-least-32-bytes";

fn config() -> AuthrConfig {
    AuthrConfig {
        app_name: "Authr Crypto Tests".into(),
        base_url: "https://api.example.com".into(),
        base_path: "/api/auth".into(),
        secret: SECRET.into(),
        trusted_origins: Default::default(),
    }
}

mod default_implementations {
    use super::*;

    #[tokio::test]
    async fn password_pair_uses_argon2id() {
        let crypto = AuthrCrypto::from_secret(SECRET);

        let hash = crypto
            .hash_password("correct horse battery staple".into())
            .await
            .unwrap();

        assert!(hash.starts_with("$argon2id$"));
        assert!(
            crypto
                .verify_password("correct horse battery staple".into(), hash.clone())
                .await
                .unwrap()
        );
        assert!(
            !crypto
                .verify_password("wrong password".into(), hash)
                .await
                .unwrap()
        );
    }

    #[test]
    fn session_token_pair_hashes_and_verifies() {
        let crypto = AuthrCrypto::from_secret(SECRET);

        let hash = crypto.hash_session_token("session-token").unwrap();

        assert_eq!(hash.len(), 64);
        assert_eq!(hash, crypto.hash_session_token("session-token").unwrap());
        assert_ne!(hash, crypto.hash_session_token("other-token").unwrap());
        assert!(crypto.verify_session_token("session-token", &hash).unwrap());
        assert!(!crypto.verify_session_token("other-token", &hash).unwrap());
        assert_ne!(
            hash,
            crypto
                .hash_verification_identifier("session-token")
                .unwrap()
        );
    }

    #[test]
    fn verification_identifier_pair_hashes_and_verifies() {
        let crypto = AuthrCrypto::from_secret(SECRET);

        let hash = crypto
            .hash_verification_identifier("reset-password:token")
            .unwrap();

        assert_eq!(hash.len(), 64);
        assert_eq!(
            hash,
            crypto
                .hash_verification_identifier("reset-password:token")
                .unwrap()
        );
        assert_ne!(
            hash,
            crypto
                .hash_verification_identifier("reset-password:other")
                .unwrap()
        );
        assert!(
            crypto
                .verify_verification_identifier("reset-password:token", &hash)
                .unwrap()
        );
        assert!(
            !crypto
                .verify_verification_identifier("reset-password:other", &hash)
                .unwrap()
        );
    }

    #[test]
    fn encryption_pair_round_trips_and_uses_v1_format() {
        let crypto = AuthrCrypto::from_secret(SECRET);

        let encrypted = crypto.encrypt("sensitive value").unwrap();

        assert!(encrypted.starts_with("enc:v1:"));
        assert_ne!(encrypted, crypto.encrypt("sensitive value").unwrap());
        assert_eq!(crypto.decrypt(&encrypted).unwrap(), "sensitive value");
        assert_eq!(crypto.decrypt(&crypto.encrypt("").unwrap()).unwrap(), "");
        assert_eq!(
            crypto
                .decrypt(&crypto.encrypt("こんにちは 🔐 Привет").unwrap())
                .unwrap(),
            "こんにちは 🔐 Привет"
        );
        assert!(crypto.encrypt_optional(Some("optional")).unwrap().is_some());
        assert_eq!(
            crypto
                .decrypt_optional(Some(&crypto.encrypt("optional").unwrap()))
                .unwrap()
                .as_deref(),
            Some("optional")
        );
        assert_eq!(crypto.encrypt_optional(None).unwrap(), None);
        assert_eq!(crypto.decrypt_optional(None).unwrap(), None);
    }

    #[test]
    fn different_secrets_produce_different_hashes_and_ciphertexts() {
        let first = AuthrCrypto::from_secret("first-secret");
        let second = AuthrCrypto::from_secret("second-secret");

        assert_ne!(
            first.hash_session_token("token").unwrap(),
            second.hash_session_token("token").unwrap()
        );
        assert_ne!(
            first.hash_verification_identifier("identifier").unwrap(),
            second.hash_verification_identifier("identifier").unwrap()
        );

        let encrypted = first.encrypt("sensitive data").unwrap();
        assert!(second.decrypt(&encrypted).is_err());
    }

    #[test]
    fn debug_does_not_expose_secret_material() {
        let debug = format!("{:?}", AuthrCrypto::from_secret(SECRET));

        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(SECRET));

        let store = AuthrStore::with_crypto(Arc::new(()), AuthrCrypto::from_secret(SECRET));
        let pool_debug = format!("{store:?}");

        assert!(pool_debug.contains("[REDACTED]"));
        assert!(!pool_debug.contains(SECRET));
    }
}

mod custom_pairs {
    use super::*;

    #[tokio::test]
    async fn password_pair_is_used_for_hash_and_verify() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hash_calls = Arc::clone(&calls);
        let verify_calls = Arc::clone(&calls);

        let crypto = AuthrCrypto::from_secret(SECRET).with_password(
            move |password: String| {
                let calls = Arc::clone(&hash_calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(format!("custom-password:{password}"))
                }
            },
            move |password: String, hash: String| {
                let calls = Arc::clone(&verify_calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(hash == format!("custom-password:{password}"))
                }
            },
        );

        let hash = crypto.hash_password("secret".into()).await.unwrap();
        assert_eq!(hash, "custom-password:secret");
        assert!(
            crypto
                .verify_password("secret".into(), hash.clone())
                .await
                .unwrap()
        );
        assert!(!crypto.verify_password("wrong".into(), hash).await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn session_token_pair_is_used_for_hash_and_verify() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hash_calls = Arc::clone(&calls);
        let verify_calls = Arc::clone(&calls);

        let crypto = AuthrCrypto::from_secret(SECRET).with_session_token(
            move |token| {
                hash_calls.fetch_add(1, Ordering::SeqCst);
                Ok(format!("custom-session:{token}"))
            },
            move |token, hash| {
                verify_calls.fetch_add(1, Ordering::SeqCst);
                Ok(hash == format!("custom-session:{token}"))
            },
        );

        let hash = crypto.hash_session_token("token").unwrap();
        assert_eq!(hash, "custom-session:token");
        assert!(crypto.verify_session_token("token", &hash).unwrap());
        assert!(!crypto.verify_session_token("other", &hash).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn verification_identifier_pair_is_used_for_hash_and_verify() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hash_calls = Arc::clone(&calls);
        let verify_calls = Arc::clone(&calls);

        let crypto = AuthrCrypto::from_secret(SECRET).with_verification_identifier(
            move |identifier| {
                hash_calls.fetch_add(1, Ordering::SeqCst);
                Ok(format!("custom-verification:{identifier}"))
            },
            move |identifier, hash| {
                verify_calls.fetch_add(1, Ordering::SeqCst);
                Ok(hash == format!("custom-verification:{identifier}"))
            },
        );

        let hash = crypto
            .hash_verification_identifier("reset-password:token")
            .unwrap();
        assert_eq!(hash, "custom-verification:reset-password:token");
        assert!(
            crypto
                .verify_verification_identifier("reset-password:token", &hash)
                .unwrap()
        );
        assert!(
            !crypto
                .verify_verification_identifier("reset-password:other", &hash)
                .unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn encryption_pair_is_used_for_encrypt_and_decrypt() {
        let calls = Arc::new(AtomicUsize::new(0));
        let encrypt_calls = Arc::clone(&calls);
        let decrypt_calls = Arc::clone(&calls);

        let crypto = AuthrCrypto::from_secret(SECRET).with_encryption(
            move |plaintext| {
                encrypt_calls.fetch_add(1, Ordering::SeqCst);
                Ok(format!("custom-cipher:{plaintext}"))
            },
            move |encrypted| {
                decrypt_calls.fetch_add(1, Ordering::SeqCst);
                encrypted
                    .strip_prefix("custom-cipher:")
                    .map(str::to_owned)
                    .ok_or(AuthrCryptoError::InvalidCiphertext)
            },
        );

        let encrypted = crypto.encrypt("secret").unwrap();
        assert_eq!(encrypted, "custom-cipher:secret");
        assert_eq!(crypto.decrypt(&encrypted).unwrap(), "secret");
        assert!(matches!(
            crypto.decrypt("not-custom"),
            Err(AuthrCryptoError::InvalidCiphertext)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn pairs_propagate_errors() {
        let crypto = AuthrCrypto::from_secret(SECRET)
            .with_password(
                |_: String| async { Err(AuthrCryptoError::PasswordHashing) },
                |_: String, _: String| async { Err(AuthrCryptoError::PasswordVerification) },
            )
            .with_session_token(
                |_| Err(AuthrCryptoError::TokenHashing),
                |_, _| Err(AuthrCryptoError::TokenVerification),
            )
            .with_verification_identifier(
                |_| Err(AuthrCryptoError::TokenHashing),
                |_, _| Err(AuthrCryptoError::TokenVerification),
            )
            .with_encryption(
                |_| Err(AuthrCryptoError::Encryption),
                |_| Err(AuthrCryptoError::Decryption),
            );

        assert!(matches!(
            crypto.hash_password("password".into()).await,
            Err(AuthrCryptoError::PasswordHashing)
        ));
        assert!(matches!(
            crypto
                .verify_password("password".into(), "hash".into())
                .await,
            Err(AuthrCryptoError::PasswordVerification)
        ));
        assert!(matches!(
            crypto.hash_session_token("token"),
            Err(AuthrCryptoError::TokenHashing)
        ));
        assert!(matches!(
            crypto.verify_session_token("token", "hash"),
            Err(AuthrCryptoError::TokenVerification)
        ));
        assert!(matches!(
            crypto.hash_verification_identifier("identifier"),
            Err(AuthrCryptoError::TokenHashing)
        ));
        assert!(matches!(
            crypto.verify_verification_identifier("identifier", "hash"),
            Err(AuthrCryptoError::TokenVerification)
        ));
        assert!(matches!(
            crypto.encrypt("plaintext"),
            Err(AuthrCryptoError::Encryption)
        ));
        assert!(matches!(
            crypto.decrypt("ciphertext"),
            Err(AuthrCryptoError::Decryption)
        ));
    }

    #[tokio::test]
    async fn config_applies_all_operation_pairs() {
        let crypto = AuthrCrypto::from_secret(SECRET).with_config(
            AuthrCryptoConfig::new()
                .password(
                    |password: String| async move { Ok(format!("cfg-password:{password}")) },
                    |password: String, hash: String| async move {
                        Ok(hash == format!("cfg-password:{password}"))
                    },
                )
                .session_token(
                    |token| Ok(format!("cfg-session:{token}")),
                    |token, hash| Ok(hash == format!("cfg-session:{token}")),
                )
                .verification_identifier(
                    |identifier| Ok(format!("cfg-identifier:{identifier}")),
                    |identifier, hash| Ok(hash == format!("cfg-identifier:{identifier}")),
                )
                .encryption(
                    |plaintext| Ok(format!("cfg-encrypted:{plaintext}")),
                    |encrypted| {
                        encrypted
                            .strip_prefix("cfg-encrypted:")
                            .map(str::to_owned)
                            .ok_or(AuthrCryptoError::InvalidCiphertext)
                    },
                ),
        );

        let password_hash = crypto.hash_password("secret".into()).await.unwrap();
        assert_eq!(password_hash, "cfg-password:secret");
        assert!(
            crypto
                .verify_password("secret".into(), password_hash)
                .await
                .unwrap()
        );

        let session_hash = crypto.hash_session_token("token").unwrap();
        assert_eq!(session_hash, "cfg-session:token");
        assert!(crypto.verify_session_token("token", &session_hash).unwrap());

        let identifier_hash = crypto.hash_verification_identifier("identifier").unwrap();
        assert_eq!(identifier_hash, "cfg-identifier:identifier");
        assert!(
            crypto
                .verify_verification_identifier("identifier", &identifier_hash)
                .unwrap()
        );

        let encrypted = crypto.encrypt("secret").unwrap();
        assert_eq!(encrypted, "cfg-encrypted:secret");
        assert_eq!(crypto.decrypt(&encrypted).unwrap(), "secret");
    }
}

mod builder_integration {
    use super::*;

    #[tokio::test]
    async fn configures_pairs_independently_and_uses_them_in_pool() {
        let router = Authr::<()>::new()
            .config(config())
            .store(Arc::new(()))
            .crypto(AuthrCryptoConfig::new().password(
                |password: String| async move { Ok(format!("custom-password:{password}")) },
                |password: String, hash: String| async move {
                    Ok(hash == format!("custom-password:{password}"))
                },
            ))
            .build()
            .await
            .unwrap();

        let store = router.get_app_data::<AuthrStore<()>>().unwrap();
        let default_crypto = AuthrCrypto::from_secret(SECRET);

        let password_hash = store.hash_password("secret".into()).await.unwrap();
        assert_eq!(password_hash, "custom-password:secret");
        assert!(
            store
                .verify_password("secret".into(), password_hash)
                .await
                .unwrap()
        );

        // Unconfigured pairs keep their defaults.
        assert_eq!(
            store.crypto().hash_session_token("token").unwrap(),
            default_crypto.hash_session_token("token").unwrap()
        );
        assert_eq!(
            store
                .crypto()
                .hash_verification_identifier("identifier")
                .unwrap(),
            default_crypto
                .hash_verification_identifier("identifier")
                .unwrap()
        );
        let encrypted = store.encrypt("secret").unwrap();
        assert!(encrypted.starts_with("enc:v1:"));
        assert_eq!(store.decrypt(&encrypted).unwrap(), "secret");
    }

    #[tokio::test]
    async fn replaces_each_pair_atomically_without_mixing_halves() {
        let old_verifier_calls = Arc::new(AtomicUsize::new(0));
        let old_verifier = Arc::clone(&old_verifier_calls);

        let router = Authr::<()>::new()
            .config(config())
            .store(Arc::new(()))
            .crypto(
                AuthrCryptoConfig::new()
                    .password(
                        |password: String| async move { Ok(format!("old:{password}")) },
                        move |password: String, hash: String| {
                            let calls = Arc::clone(&old_verifier);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                Ok(hash == format!("old:{password}"))
                            }
                        },
                    )
                    .session_token(
                        |token| Ok(format!("old-session:{token}")),
                        |token, hash| Ok(hash == format!("old-session:{token}")),
                    ),
            )
            .crypto(
                AuthrCryptoConfig::new()
                    .password(
                        |password: String| async move { Ok(format!("new:{password}")) },
                        |password: String, hash: String| async move {
                            Ok(hash == format!("new:{password}"))
                        },
                    )
                    .session_token(
                        |token| Ok(format!("new-session:{token}")),
                        |token, hash| Ok(hash == format!("new-session:{token}")),
                    ),
            )
            .build()
            .await
            .unwrap();

        let store = router.get_app_data::<AuthrStore<()>>().unwrap();

        let password_hash = store.hash_password("secret".into()).await.unwrap();
        assert_eq!(password_hash, "new:secret");
        assert!(
            store
                .verify_password("secret".into(), "old:secret".into())
                .await
                .unwrap()
                == false
        );
        assert_eq!(
            old_verifier_calls.load(Ordering::SeqCst),
            0,
            "the old verifier must not remain active after replacing the pair"
        );

        let token_hash = store.hash_session_token("token").unwrap();
        assert_eq!(token_hash, "new-session:token");
        assert!(store.verify_session_token("token", &token_hash).unwrap());
        assert!(
            !store
                .verify_session_token("token", "old-session:token")
                .unwrap()
        );
    }
}

mod cloning_and_sharing {
    use super::*;

    #[test]
    fn crypto_and_pool_share_configured_closures() {
        let hash_calls = Arc::new(AtomicUsize::new(0));
        let verify_calls = Arc::new(AtomicUsize::new(0));
        let session_calls = Arc::new(AtomicUsize::new(0));

        let crypto = AuthrCrypto::from_secret(SECRET)
            .with_session_token(
                {
                    let calls = Arc::clone(&session_calls);
                    move |token| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(format!("shared-session:{token}"))
                    }
                },
                |token, hash| Ok(hash == format!("shared-session:{token}")),
            )
            .with_verification_identifier(
                {
                    let calls = Arc::clone(&hash_calls);
                    move |identifier| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(format!("shared-verification:{identifier}"))
                    }
                },
                {
                    let calls = Arc::clone(&verify_calls);
                    move |identifier, hash| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(hash == format!("shared-verification:{identifier}"))
                    }
                },
            );

        let clone = crypto.clone();
        let store = AuthrStore::with_crypto(Arc::new(()), crypto);
        let pool_clone = store.clone();

        assert_eq!(
            store.crypto().hash_verification_identifier("id").unwrap(),
            "shared-verification:id"
        );
        assert_eq!(
            pool_clone
                .crypto()
                .hash_verification_identifier("id")
                .unwrap(),
            "shared-verification:id"
        );
        assert!(
            clone
                .verify_verification_identifier("id", "shared-verification:id")
                .unwrap()
        );
        assert_eq!(hash_calls.load(Ordering::SeqCst), 2);
        assert_eq!(verify_calls.load(Ordering::SeqCst), 1);

        let hash = pool_clone.hash_session_token("token").unwrap();
        assert_eq!(store.hash_session_token("token").unwrap(), hash);
        assert!(pool_clone.verify_session_token("token", &hash).unwrap());
        assert_eq!(session_calls.load(Ordering::SeqCst), 2);
    }
}
