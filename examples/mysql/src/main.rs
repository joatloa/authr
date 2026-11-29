
use std::{env, error::Error};

use dotenvy::dotenv;
use tracing_subscriber::EnvFilter;

use authr::{
    core::config::AuthrConfig,
    database::diesel::DieselDatabase,
    oauth::SocialProviders,
    server::{create_context, run_authr},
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
    let mut auth_config = AuthrConfig::new(
        "Mysql Test",
        "http://127.0.0.1:6767",
        env::var("SECRET").expect("SECRET must be set"),
    );

    // ----- Database
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let database = DieselDatabase::from_url(&database_url).await?;

    // ----- Context and Server
    let context = create_context(auth_config, database).await?;

    run_authr(context, (127.0.0.1, 6767)).await?;

    Ok(())
}
