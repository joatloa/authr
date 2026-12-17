pub mod account;
pub mod auth;
pub mod email;
pub mod password;
pub mod session;
pub mod types;
pub mod user;

use account::*;
use auth::*;
use email::*;
use password::*;
use session::*;
use types::*;
use user::*;

// -------------------- Endpoints --------------------

use uniroute::Endpoint;

use authr_core::AuthrStore;

use crate::{
    auth::database::AuthDatabaseOperations,
    common::middleware::{no_referrer, no_store},
    endpoint, protected_endpoint,
};

pub fn auth_endpoints<P>(base_path: &str) -> Vec<Endpoint>
where
    P: Send + Sync + 'static,
    AuthrStore<P>: AuthDatabaseOperations,
{
    [
        // ---------- Auth Flow
        // Email
        endpoint!(
            sign_up_email,
            middlewares: [no_store]
        ),
        endpoint!(
            sign_in_email,
            middlewares: [no_store]
        ),
        // Social
        endpoint!(
            sign_in_social,
            middlewares: [no_store]
        ),
        endpoint!(
            callback,
            middlewares: [no_store, no_referrer]
        ),
        // Sign Out
        endpoint!(
            sign_out,
            middlewares: [no_store]
        ),
        // ---------- Password
        endpoint!(
            request_password_reset,
            middlewares: [no_store]
        ),
        endpoint!(
            reset_password_callback,
            middlewares: [no_store, no_referrer]
        ),
        endpoint!(
            reset_password,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            verify_password,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            change_password,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            set_password,
            middlewares: [no_store]
        ),
        // ---------- Email
        endpoint!(
            send_verification_email,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            change_email,
            middlewares: [no_store]
        ),
        endpoint!(
            verify_email,
            middlewares: [no_store, no_referrer]
        ),
        // ---------- Session
        endpoint!(
            get_session,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            list_sessions,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            revoke_session,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            revoke_sessions,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            revoke_other_sessions,
            middlewares: [no_store]
        ),
        // ---------- User
        protected_endpoint!(
            update_user,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            delete_user,
            middlewares: [no_store]
        ),
        endpoint!(
            delete_user_callback,
            middlewares: [no_store, no_referrer]
        ),
        // ---------- Account
        protected_endpoint!(
            list_accounts,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            get_access_token,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            refresh_token,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            account_info,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            link_social,
            middlewares: [no_store]
        ),
        protected_endpoint!(
            unlink_account,
            middlewares: [no_store]
        ),
    ]
    .into_iter()
    .map(|endpoint| endpoint.path_prefix(base_path))
    .collect()
}
