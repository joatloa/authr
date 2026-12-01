use authr_operations::auth::{
    MetadataConfig,
    email::{SignInEmailInput, SignUpInput},
};

use crate::common::REQUEST_ORIGIN;

pub fn metadata_config() -> MetadataConfig {
    MetadataConfig {
        ip_address: None,
        user_agent: None,
    }
}

pub fn sign_up_input(email: &str, password: &str) -> SignUpInput {
    SignUpInput {
        email: email.to_owned(),
        password: password.to_owned(),
        name: "Test User".to_owned(),
        image: None,
        remember_me: false,
        callback_url: None,
        request_origin: REQUEST_ORIGIN.to_owned(),
    }
}

pub fn sign_in_input(email: &str, password: &str) -> SignInEmailInput {
    SignInEmailInput {
        email: email.to_owned(),
        password: password.to_owned(),
        remember_me: false,
        callback_url: None,
        request_origin: REQUEST_ORIGIN.to_owned(),
    }
}
