use diesel_async::{AsyncMigrationHarness, pooled_connection::deadpool::Pool};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

use authr_core::database::AuthDatabaseError;

use super::database::AnyConnection;

#[cfg(feature = "mysql")]
const MYSQL_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/mysql");
#[cfg(feature = "postgres")]
const POSTGRES_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgres");
#[cfg(feature = "sqlite")]
const SQLITE_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");

/// Runs pending migrations for the selected database backend.
pub async fn run_pending_migrations(pool: &Pool<AnyConnection>) -> Result<(), AuthDatabaseError> {
    let connection = pool
        .get()
        .await
        .map_err(|error| AuthDatabaseError::Connection(error.to_string()))?;

    let migrations = match &*connection {
        #[cfg(feature = "mysql")]
        AnyConnection::Mysql(_) => MYSQL_MIGRATIONS,
        #[cfg(feature = "postgres")]
        AnyConnection::Postgres(_) => POSTGRES_MIGRATIONS,
        #[cfg(feature = "sqlite")]
        AnyConnection::Sqlite(_) => SQLITE_MIGRATIONS,
    };

    let mut harness = AsyncMigrationHarness::new(connection);

    harness
        .run_pending_migrations(migrations)
        .map_err(|error| AuthDatabaseError::Migration(error.to_string()))?;

    Ok(())
}
