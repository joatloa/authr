use std::sync::Arc;

use authr_plugins::common::{DatabaseOperationsError, SqlxPool};

/// Creates an isolated in-memory SQLite database.
pub async fn create_pool() -> Result<Arc<SqlxPool>, DatabaseOperationsError> {
    let pool = authr_plugins::common::create_pool("sqlite::memory:").await?;
    Ok(Arc::new(pool))
}
