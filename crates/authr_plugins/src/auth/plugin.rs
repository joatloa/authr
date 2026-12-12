use std::error::Error;

use async_trait::async_trait;
use authr_core::{AuthrDatabase, Plugin, PluginContext};

use uniroute::{Endpoint, Router};

use crate::{
    auth::{
        AuthPluginConfig, AuthPluginContext,
        database::{
            AuthDatabaseSchema, migrations::run_pending_migrations,
            operations::AuthDatabaseOperations,
        },
        handlers, middleware,
    },
    common::SqlxPool,
};

pub struct AuthPlugin {
    config: AuthPluginConfig,
}

impl AuthPlugin {
    pub fn new(config: AuthPluginConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Plugin<SqlxPool> for AuthPlugin {
    fn identifier(&self) -> &'static str {
        "auth"
    }

    async fn initialize(
        &self,
        context: PluginContext<'_, SqlxPool>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // ----- Setup Database
        run_pending_migrations(context.database.pool()).await?;
        context.database.insert_extension(AuthDatabaseSchema::new());

        // ---- Add middleware
        let updated_router = Router::middleware(
            std::mem::take(context.router),
            middleware::require_session::<SqlxPool>,
        );

        // ---- Add routes
        let updated_router = updated_router
            .endpoints(auth_endpoints::<SqlxPool>(&context.config.base_path))
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;

        // ----- Add Plugin Context
        let plugin_ctx = AuthPluginContext::new(self.config.clone()).await.map_err(
            |error| -> Box<dyn std::error::Error + Send + Sync> {
                Box::new(std::io::Error::other(error))
            },
        )?;

        *context.router = updated_router.app_data(plugin_ctx);

        Ok(())
    }
}

// -------------------- Paths --------------------

macro_rules! endpoint {
    ($handler:ident) => {
        paste::paste! {
            Endpoint::handler_with_utoipa::<
                handlers::[<__path_ $handler>],
                _, _, _
            >(handlers::$handler::<D>)
        }
    };
}

macro_rules! protected_endpoint {
    ($handler:ident) => {
        endpoint!($handler).middleware(middleware::require_session::<D>)
    };
}

pub fn auth_endpoints<D>(base_path: &str) -> Vec<Endpoint>
where
    D: Send + Sync + 'static,
    AuthrDatabase<D>: AuthDatabaseOperations,
{
    [
        // ---------- Auth Flow
        // Email
        endpoint!(sign_up),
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
        protected_endpoint!(link_social_account),
        protected_endpoint!(unlink_account),
    ]
    .into_iter()
    .map(|endpoint| endpoint.path_prefix(base_path))
    .collect()
}
