#![allow(unused)]

use authr_core::database::{AuthDatabase, AuthDatabaseError, AuthDatabaseResult};

#[cfg(feature = "redb")]
use authr_database::redb::RedbDatabase;

#[cfg(any(feature = "mysql", feature = "postgres", feature = "sqlite"))]
use authr_database::diesel::DieselDatabase;

// -------------------- Backend Selection --------------------

#[cfg(not(any(
    feature = "redb",
    feature = "mysql",
    feature = "postgres",
    feature = "sqlite"
)))]
compile_error!("Enable exactly one database backend feature.");

#[cfg(any(
    all(
        feature = "redb",
        any(feature = "mysql", feature = "postgres", feature = "sqlite")
    ),
    all(feature = "mysql", any(feature = "postgres", feature = "sqlite")),
    all(feature = "postgres", feature = "sqlite"),
))]
compile_error!("Enable exactly one database backend feature.");

// -------------------- Database Factory --------------------

pub async fn create_database() -> AuthDatabaseResult<Box<dyn AuthDatabase>> {
    #[cfg(feature = "redb")]
    {
        return Ok(Box::new(RedbDatabase::new()?));
    }

    #[cfg(any(feature = "mysql", feature = "postgres", feature = "sqlite"))]
    {
        let url = std::env::var("AUTHR_TEST_DATABASE_URL").map_err(|error| {
            AuthDatabaseError::Connection(format!("AUTHR_TEST_DATABASE_URL is not set: {error}"))
        })?;

        let database = DieselDatabase::from_url(&url).await?;

        Ok(Box::new(database))
    }
}
