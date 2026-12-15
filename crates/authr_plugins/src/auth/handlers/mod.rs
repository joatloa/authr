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

use authr_core::AuthrPool;

use crate::{auth::database::AuthDatabaseOperations, endpoint, protected_endpoint};

pub fn auth_endpoints<P>(base_path: &str) -> Vec<Endpoint>
where
    P: Send + Sync + 'static,
    AuthrPool<P>: AuthDatabaseOperations,
{
    [
        // ---------- Auth Flow
        // Email
        endpoint!(sign_up_email),
        endpoint!(sign_in_email),
        // Social
        endpoint!(sign_in_social),
        endpoint!(callback),
        // Sign Out
        endpoint!(sign_out),
        // ---------- Password
        endpoint!(request_password_reset),
        endpoint!(reset_password_callback),
        endpoint!(reset_password),
        protected_endpoint!(verify_password),
        protected_endpoint!(change_password),
        protected_endpoint!(set_password),
        // ---------- Email
        endpoint!(send_verification_email),
        protected_endpoint!(change_email),
        endpoint!(verify_email),
        // ---------- Session
        endpoint!(get_session),
        protected_endpoint!(list_sessions),
        protected_endpoint!(revoke_session),
        protected_endpoint!(revoke_sessions),
        protected_endpoint!(revoke_other_sessions),
        // ---------- User
        protected_endpoint!(update_user),
        protected_endpoint!(delete_user),
        protected_endpoint!(delete_user_callback),
        // ---------- Account
        protected_endpoint!(list_accounts),
        protected_endpoint!(get_access_token),
        protected_endpoint!(refresh_token),
        protected_endpoint!(account_info),
        protected_endpoint!(link_social),
        protected_endpoint!(unlink_account),
    ]
    .into_iter()
    .map(|endpoint| endpoint.path_prefix(base_path))
    .collect()
}
