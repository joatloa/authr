use oauth2::{PkceCodeChallenge, PkceCodeVerifier};

// -------------------- PKCE --------------------

/// Generates an S256 PKCE challenge and its corresponding verifier.
pub fn generate_pkce_pair() -> (PkceCodeChallenge, PkceCodeVerifier) {
    PkceCodeChallenge::new_random_sha256()
}
