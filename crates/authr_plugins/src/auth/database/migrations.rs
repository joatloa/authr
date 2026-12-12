use sqlx::migrate::Migrator;

use crate::common::{DatabaseOperationsError, SqlxPool};

#[cfg(feature = "mysql")]
pub static MYSQL_MIGRATOR: Migrator = sqlx::migrate!("migrations/auth/mysql");
#[cfg(feature = "postgres")]
pub static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("migrations/auth/postgres");
#[cfg(feature = "sqlite")]
pub static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("migrations/auth/sqlite");

/// Runs pending SQL migrations for the given migration directory.
pub async fn run_pending_migrations(pool: &SqlxPool) -> Result<(), DatabaseOperationsError> {
    match pool {
        #[cfg(feature = "mysql")]
        SqlxPool::Mysql(pool) => MYSQL_MIGRATOR.run(pool).await,
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => POSTGRES_MIGRATOR.run(pool).await,
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => SQLITE_MIGRATOR.run(pool).await,
    }
    .map_err(|error| DatabaseOperationsError::Migration(error.to_string()))?;

    Ok(())
}
