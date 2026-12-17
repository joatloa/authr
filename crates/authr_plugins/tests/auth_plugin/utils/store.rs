use std::error::Error;

use authr_core::AuthrStore;
use authr_plugins::{
    auth::{database::AuthDatabaseOperations, handlers::email::VERIFICATION_PREFIX_EMAIL},
    common::SqlxPool,
};

use crate::common::TEST_EMAIL;

pub async fn execute_sql(
    store: &AuthrStore<SqlxPool>,
    sql: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let sqlx_pool: &SqlxPool = store.pool();

    match sqlx_pool {
        SqlxPool::Sqlite(pool) => {
            sqlx::query(sql).execute(pool).await?;
        }
        #[allow(unreachable_patterns)]
        _ => unreachable!("tests run against SQLite"),
    }

    Ok(())
}

pub async fn user_count(store: &AuthrStore<SqlxPool>) -> Result<usize, Box<dyn Error + Send + Sync>> {
    Ok(if store.find_user_by_email(TEST_EMAIL).await?.is_some() {
        1
    } else {
        0
    })
}

pub async fn account_count(
    store: &AuthrStore<SqlxPool>,
) -> Result<usize, Box<dyn Error + Send + Sync>> {
    let Some(user) = store.find_user_by_email(TEST_EMAIL).await? else {
        return Ok(0);
    };

    Ok(store
        .find_accounts_by_user_id(&user.id.to_string())
        .await?
        .len())
}

pub async fn email_verification_count(
    store: &AuthrStore<SqlxPool>,
    token: &str,
) -> Result<usize, Box<dyn Error + Send + Sync>> {
    Ok(
        if store
            .find_verification_by_identifier(&format!("{}{}", VERIFICATION_PREFIX_EMAIL, token))
            .await?
            .is_some()
        {
            1
        } else {
            0
        },
    )
}

pub async fn session_count(
    store: &AuthrStore<SqlxPool>,
) -> Result<usize, Box<dyn Error + Send + Sync>> {
    let Some(user) = store.find_user_by_email(TEST_EMAIL).await? else {
        return Ok(0);
    };

    Ok(store
        .find_sessions_by_user_id(&user.id.to_string())
        .await?
        .len())
}
