use std::error::Error;

use authr_plugins::auth::handlers::auth::SignUpEmailResponse;
use uniroute::Router;

use crate::{
    auth::request_sign_up_email,
    common::{TEST_EMAIL, TEST_NAME, TEST_PASSWORD},
};

pub async fn sign_up(router: &Router) -> Result<SignUpEmailResponse, Box<dyn Error + Send + Sync>> {
    let (_, _, response) = request_sign_up_email(
        router,
        serde_json::json!({"email": TEST_EMAIL, "password": TEST_PASSWORD, "name": TEST_NAME}),
    )
    .await;

    let res: SignUpEmailResponse = serde_json::from_value(response)?;

    Ok(res)
}
