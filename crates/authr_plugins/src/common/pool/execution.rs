#[cfg(feature = "mysql")]
use sqlx::{MySql, mysql::MySqlRow};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, postgres::PgRow};
#[cfg(feature = "sqlite")]
use sqlx::{Sqlite, sqlite::SqliteRow};

use crate::common::{DatabaseOperationsError, SqlValue, SqlxPool, Statement};

/// A fetched row from whichever backend is connected.
pub enum AnyRow {
    #[cfg(feature = "mysql")]
    Mysql(MySqlRow),
    #[cfg(feature = "postgres")]
    Postgres(PgRow),
    #[cfg(feature = "sqlite")]
    Sqlite(SqliteRow),
}

/// Runs `$body` with the concrete row bound to `$row`.
macro_rules! on_row {
    ($any:expr, |$row:ident| $body:expr) => {
        match $any {
            #[cfg(feature = "mysql")]
            AnyRow::Mysql($row) => $body,
            #[cfg(feature = "postgres")]
            AnyRow::Postgres($row) => $body,
            #[cfg(feature = "sqlite")]
            AnyRow::Sqlite($row) => $body,
        }
    };
}
pub(crate) use on_row;

/// Builds a `sqlx` query for backend `$db` from a [`Statement`], binding each
/// value with the storage type it was converted to.
macro_rules! bind_statement {
    ($db:ty, $stmt:expr) => {{
        let stmt: &Statement = $stmt;
        let mut query = sqlx::query::<$db>(&stmt.sql);
        for value in &stmt.binds {
            query = match value.clone() {
                SqlValue::Text(value) => query.bind(value),
                SqlValue::Integer(value) => query.bind(value),
                SqlValue::Float(value) => query.bind(value),
                SqlValue::Flag(value) => query.bind(value),
                SqlValue::Timestamp(value) => query.bind(value),
                SqlValue::Binary(value) => query.bind(value),
            };
        }
        query
    }};
}

/// Executes a statement and returns the number of affected rows.
pub async fn execute(pool: &SqlxPool, stmt: &Statement) -> Result<u64, DatabaseOperationsError> {
    let affected = match pool {
        #[cfg(feature = "mysql")]
        SqlxPool::Mysql(pool) => bind_statement!(MySql, stmt)
            .execute(pool)
            .await?
            .rows_affected(),
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => bind_statement!(Postgres, stmt)
            .execute(pool)
            .await?
            .rows_affected(),
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => bind_statement!(Sqlite, stmt)
            .execute(pool)
            .await?
            .rows_affected(),
    };

    Ok(affected)
}

/// Executes several statements in one transaction; any failure rolls all of
/// them back.
pub async fn execute_in_transaction(
    pool: &SqlxPool,
    statements: &[Statement],
) -> Result<(), DatabaseOperationsError> {
    match pool {
        #[cfg(feature = "mysql")]
        SqlxPool::Mysql(pool) => {
            let mut tx = pool.begin().await?;
            for stmt in statements {
                bind_statement!(MySql, stmt).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            for stmt in statements {
                bind_statement!(Postgres, stmt).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => {
            let mut tx = pool.begin().await?;
            for stmt in statements {
                bind_statement!(Sqlite, stmt).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }
    }

    Ok(())
}

pub async fn fetch_optional(
    pool: &SqlxPool,
    stmt: &Statement,
) -> Result<Option<AnyRow>, DatabaseOperationsError> {
    let row = match pool {
        #[cfg(feature = "mysql")]
        SqlxPool::Mysql(pool) => bind_statement!(MySql, stmt)
            .fetch_optional(pool)
            .await?
            .map(AnyRow::Mysql),
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => bind_statement!(Postgres, stmt)
            .fetch_optional(pool)
            .await?
            .map(AnyRow::Postgres),
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => bind_statement!(Sqlite, stmt)
            .fetch_optional(pool)
            .await?
            .map(AnyRow::Sqlite),
    };

    Ok(row)
}

pub async fn fetch_all(
    pool: &SqlxPool,
    stmt: &Statement,
) -> Result<Vec<AnyRow>, DatabaseOperationsError> {
    let rows: Vec<AnyRow> = match pool {
        #[cfg(feature = "mysql")]
        SqlxPool::Mysql(pool) => bind_statement!(MySql, stmt)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(AnyRow::Mysql)
            .collect(),
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => bind_statement!(Postgres, stmt)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(AnyRow::Postgres)
            .collect(),
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => bind_statement!(Sqlite, stmt)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(AnyRow::Sqlite)
            .collect(),
    };

    Ok(rows)
}

/// Selects a record, then deletes it by id, inside one transaction.
///
/// Returns `Ok(None)` when no record matches, or when a concurrent consumer
/// deleted it first. A mapping failure rolls the transaction back.
pub async fn consume<T, M, D>(
    pool: &SqlxPool,
    select: &Statement,
    map: M,
    id_of: impl Fn(&T) -> String + Sync,
    delete: D,
) -> Result<Option<T>, DatabaseOperationsError>
where
    T: Send,
    M: Fn(&AnyRow) -> Result<T, DatabaseOperationsError> + Sync,
    D: Fn(String) -> Statement + Sync,
{
    macro_rules! consume_in_transaction {
        ($db:ty, $variant:ident, $pool:expr) => {{
            let mut tx = $pool.begin().await?;

            let Some(row) = bind_statement!($db, select)
                .fetch_optional(&mut *tx)
                .await?
            else {
                tx.rollback().await?;
                return Ok(None);
            };

            // Mapped in its own statement so no row borrow lives across an await.
            let mapped = map(&AnyRow::$variant(row));
            let mapped = match mapped {
                Ok(mapped) => mapped,
                Err(error) => {
                    let _ = tx.rollback().await;
                    return Err(error);
                }
            };

            let delete_statement = delete(id_of(&mapped));
            let deleted = bind_statement!($db, &delete_statement)
                .execute(&mut *tx)
                .await?
                .rows_affected();

            if deleted == 0 {
                tx.rollback().await?;
                return Ok(None);
            }

            tx.commit().await?;
            Ok(Some(mapped))
        }};
    }

    match pool {
        #[cfg(feature = "mysql")]
        SqlxPool::Mysql(pool) => consume_in_transaction!(MySql, Mysql, pool),
        #[cfg(feature = "postgres")]
        SqlxPool::Postgres(pool) => consume_in_transaction!(Postgres, Postgres, pool),
        #[cfg(feature = "sqlite")]
        SqlxPool::Sqlite(pool) => consume_in_transaction!(Sqlite, Sqlite, pool),
    }
}
