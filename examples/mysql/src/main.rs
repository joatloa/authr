use std::{env, error::Error, sync::Arc};

use actix_web::{App, HttpServer, web};
use dotenvy::dotenv;
use tracing_subscriber::EnvFilter;
use uniroute::adapters::actix_adapter;

use authr::{
    core::{config::AuthrConfig, context::AuthrContext},
    database::diesel::DieselDatabase,
    http::router,
};

#[actix_web::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // ----- Configuration
    let auth_config = AuthrConfig::new(
        "Mysql Test",
        "http://127.0.0.1",
        env::var("SECRET").expect("SECRET must be set"),
    );

    // ----- Database
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let database = Arc::new(DieselDatabase::from_url(&database_url).await?);

    // ----- Context
    let context = AuthrContext::new(database, auth_config).await?;

    // ----- Backend-independent Authr router hosted by Actix
    let authr_router = web::Data::new(router::create_router(context));

    HttpServer::new(move || {
        App::new()
            .app_data(authr_router.clone())
            .default_service(web::route().to(actix_adapter::handler))
    })
    .bind(("127.0.0.1", 6767))?
    .run()
    .await?;

    Ok(())
}
