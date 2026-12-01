use authr_common::types::User;
use authr_operations::{
    account::CallbackLinkSocialAccountInput,
    auth::{
        MetadataConfig,
        email::{SignInEmailInput, SignUpInput},
    },
    user::DeleteUserInput,
};

use crate::common::{TEST_IP_ADRESS, TEST_NAME, TEST_USER_AGENT};

use super::{AUTH_ORIGIN, REQUEST_ORIGIN};

pub fn metadata_config() -> MetadataConfig {
    MetadataConfig {
        ip_address: Some(TEST_IP_ADRESS.to_owned()),
        user_agent: Some(TEST_USER_AGENT.to_owned()),
    }
}

pub fn sign_up_input(email: &str, password: &str) -> SignUpInput {
    SignUpInput {
        email: email.to_owned(),
        password: password.to_owned(),
        name: TEST_NAME.to_owned(),
        image: None,
        remember_me: false,
        request_origin: REQUEST_ORIGIN.to_owned(),
        callback_url: None,
    }
}

pub fn sign_in_input(email: &str, password: &str) -> SignInEmailInput {
    SignInEmailInput {
        email: email.to_owned(),
        password: password.to_owned(),
        remember_me: false,
        request_origin: REQUEST_ORIGIN.to_owned(),
        callback_url: None,
    }
}

pub fn callback_link_input(
    state: String,
    browser_binding_token: Option<String>,
) -> CallbackLinkSocialAccountInput {
    CallbackLinkSocialAccountInput {
        provider_id: "test".to_owned(),
        code: Some("test-authorization-code".to_owned()),
        error: None,
        error_description: None,
        state,
        browser_binding_token,
        request_origin: AUTH_ORIGIN.to_owned(),
    }
}
