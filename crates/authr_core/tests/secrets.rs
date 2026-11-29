use authr_core::crypto::AuthrSecrets;

fn secrets() -> AuthrSecrets {
    AuthrSecrets::new("test-secret-for-authr")
}

#[test]
fn secret_derivation_is_deterministic() {
    let first = secrets();
    let second = secrets();

    assert_eq!(first.session, second.session);
    assert_eq!(first.encryption, second.encryption);
    assert_eq!(first.signing, second.signing);
}

#[test]
fn secret_derivation_uses_domain_separation() {
    let secrets = secrets();

    assert_ne!(secrets.session, secrets.encryption);
    assert_ne!(secrets.session, secrets.signing);
    assert_ne!(secrets.encryption, secrets.signing);
}

#[test]
fn different_master_secrets_produce_different_keys() {
    let first = AuthrSecrets::new("first-secret");
    let second = AuthrSecrets::new("second-secret");

    assert_ne!(first.session, second.session);
    assert_ne!(first.encryption, second.encryption);
    assert_ne!(first.signing, second.signing);
}

#[test]
fn session_token_hashing_is_deterministic() {
    let secrets = secrets();

    let first = secrets.hash_session_token("session-token");
    let second = secrets.hash_session_token("session-token");

    assert_eq!(first, second);
    assert_eq!(first.len(), 64);
}

#[test]
fn session_token_hashing_distinguishes_tokens() {
    let secrets = secrets();

    let first = secrets.hash_session_token("first-token");
    let second = secrets.hash_session_token("second-token");

    assert_ne!(first, second);
}

#[test]
fn verification_identifier_uses_separate_key() {
    let secrets = secrets();

    let session_hash = secrets.hash_session_token("same-value");
    let verification_hash = secrets.hash_verification_identifier("same-value");

    assert_ne!(session_hash, verification_hash);
}

#[test]
fn verification_identifier_hashing_is_deterministic() {
    let secrets = secrets();

    let first = secrets.hash_verification_identifier("identifier");
    let second = secrets.hash_verification_identifier("identifier");

    assert_eq!(first, second);
    assert_eq!(first.len(), 64);
}

#[test]
fn encryption_decryption_round_trip() {
    let secrets = secrets();
    let plaintext = "sensitive OAuth access token";

    let encrypted = secrets.encrypt(plaintext).unwrap();

    assert_eq!(secrets.decrypt(&encrypted).unwrap(), plaintext);
}

#[test]
fn encryption_supports_empty_plaintext() {
    let secrets = secrets();

    let encrypted = secrets.encrypt("").unwrap();

    assert_eq!(secrets.decrypt(&encrypted).unwrap(), "");
}

#[test]
fn encryption_supports_unicode() {
    let secrets = secrets();
    let plaintext = "こんにちは 🔐 Привет";

    let encrypted = secrets.encrypt(plaintext).unwrap();

    assert_eq!(secrets.decrypt(&encrypted).unwrap(), plaintext);
}

#[test]
fn encryption_uses_random_nonce() {
    let secrets = secrets();
    let plaintext = "same plaintext";

    let first = secrets.encrypt(plaintext).unwrap();
    let second = secrets.encrypt(plaintext).unwrap();

    assert_ne!(first, second);

    assert_eq!(secrets.decrypt(&first).unwrap(), plaintext);
    assert_eq!(secrets.decrypt(&second).unwrap(), plaintext);
}

#[test]
fn decryption_rejects_wrong_key() {
    let first = AuthrSecrets::new("first-secret");
    let second = AuthrSecrets::new("second-secret");

    let encrypted = first.encrypt("sensitive data").unwrap();

    assert!(second.decrypt(&encrypted).is_err());
}

#[test]
fn debug_does_not_expose_secret_material() {
    let secrets = secrets();

    let debug = format!("{secrets:?}");

    assert!(debug.contains("[REDACTED]"));

    for key in [&secrets.session, &secrets.encryption, &secrets.signing] {
        let key_hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();

        assert!(!debug.contains(&key_hex));
    }
}
