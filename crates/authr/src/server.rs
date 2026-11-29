use std::{io, net, sync::Arc};

use actix_web::{App, HttpServer, web};
use authr_core::{
    config::AuthrConfig, context::AuthrContext, database::AuthDatabase, error::AuthrCoreError,
};
use authr_http::{middleware::rate_limit::RateLimiter, router};

// -------------------- Context --------------------

/// Creates an initialized authentication context using the supplied database.
///
/// This is independent of Actix Web and can be used without starting a server.
pub async fn create_context<D: AuthDatabase + 'static>(
    config: AuthrConfig,
    database: Arc<D>,
) -> Result<AuthrContext<D>, AuthrCoreError> {
    AuthrContext::new(database, config).await
}

// -------------------- Server --------------------

/// Attaches an initialized context to an Actix application and runs the server.
///
/// The database is already owned by `context`; server startup does not create
/// or initialize database connections.
pub async fn run_authr<D: AuthDatabase + 'static>(
    context: AuthrContext<D>,
    addrs: impl net::ToSocketAddrs,
) -> io::Result<()> {
    let config = context.config();
    let base_path = config.base_path.clone();

    let context = web::Data::new(context);
    let rate_limiter = web::Data::new(RateLimiter::new(
        context.config().rate_limit.clone(),
        base_path.clone(),
    ));

    HttpServer::new(move || {
        App::new()
            .app_data(context.clone())
            .app_data(rate_limiter.clone())
            .service(web::scope(&base_path).configure(router::config::<D>))
    })
    .bind(addrs)?
    .run()
    .await
}
