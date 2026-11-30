use std::{io, net};

use actix_web::{App, HttpServer, web};
use authr_core::{context::AuthrContext, database::AuthDatabase};

use crate::{middleware::rate_limit::RateLimiter, router};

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
        context.config().security.rate_limit.clone(),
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
