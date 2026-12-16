use std::error::Error;

use authr_core::AuthrPool;
use authr_plugins::{
    auth::{database::AuthDatabaseOperations, handlers::email::VERIFICATION_PREFIX_EMAIL},
    common::SqlxPool,
};

use crate::common::TEST_EMAIL;

pub async fn execute_sql(
    pool: &AuthrPool<SqlxPool>,
    sql: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let pool: &SqlxPool = pool.pool();

    match pool {
        SqlxPool::Sqlite(pool) => {
            sqlx::query(sql).execute(pool).await?;
        }
        #[allow(unreachable_patterns)]
        _ => unreachable!("tests run against SQLite"),
    }

    Ok(())
}

pub async fn user_count(pool: &AuthrPool<SqlxPool>) -> Result<usize, Box<dyn Error + Send + Sync>> {
    Ok(if pool.find_user_by_email(TEST_EMAIL).await?.is_some() {
        1
    } else {
        0
    })
}

pub async fn account_count(
    pool: &AuthrPool<SqlxPool>,
) -> Result<usize, Box<dyn Error + Send + Sync>> {
    let Some(user) = pool.find_user_by_email(TEST_EMAIL).await? else {
        return Ok(0);
    };

    Ok(pool
        .find_accounts_by_user_id(&user.id.to_string())
        .await?
        .len())
}

pub async fn email_verification_count(
    pool: &AuthrPool<SqlxPool>,
    token: &str,
) -> Result<usize, Box<dyn Error + Send + Sync>> {
    Ok(
        if pool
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
    pool: &AuthrPool<SqlxPool>,
) -> Result<usize, Box<dyn Error + Send + Sync>> {
    let Some(user) = pool.find_user_by_email(TEST_EMAIL).await? else {
        return Ok(0);
    };

    Ok(pool
        .find_sessions_by_user_id(&user.id.to_string())
        .await?
        .len())
}
