use argon2::{Algorithm, Argon2, Params, Version};

/// Creates an Argon2id instance configured for password hashing.
pub fn create_argon() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("Invalid Argon2 parameters");

    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}
