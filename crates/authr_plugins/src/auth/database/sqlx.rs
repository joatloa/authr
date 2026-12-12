use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::QueryBuilder;

#[cfg(feature = "mysql")]
use sqlx::{MySql, mysql::MySqlRow};
#[cfg(feature = "postgres")]
use sqlx::{PgPool, postgres::PgRow};
#[cfg(feature = "sqlite")]
use sqlx::{Sqlite, sqlite::SqliteRow};

use authr_core::{
    AuthrDatabase,
    crypto::{AuthrCryptoError, AuthrSecrets, ENCRYPTION_PREFIX},
};

use crate::{
    auth::{
        database::{AuthDatabaseSchema, operations::AuthDatabaseOperations, rows::*},
        types::{Account, Session, User, Verification},
    },
    common::{DatabaseOperationsError, SqlxPool},
};

// -------------------- Encryption & Token Hashing --------------------

pub(crate) fn encrypt_optional(
    secrets: &AuthrSecrets,
    value: Option<&str>,
) -> Result<Option<String>, DatabaseOperationsError> {
    value
        .map(|value| secrets.encrypt(value))
        .transpose()
        .map_err(Into::into)
}

pub(crate) fn decrypt_optional(
    secrets: &AuthrSecrets,
    value: Option<String>,
) -> Result<Option<String>, DatabaseOperationsError> {
    value
        .map(|value| decrypt_value(secrets, &value))
        .transpose()
        .map_err(Into::into)
}

pub(crate) fn decrypt_value(
    secrets: &AuthrSecrets,
    value: &str,
) -> Result<String, AuthrCryptoError> {
    if value.starts_with(ENCRYPTION_PREFIX) {
        secrets.decrypt(value)
    } else {
        Ok(value.to_owned())
    }
}

const HASHED_IDENTIFIER_PREFIX: &str = "hmac:v1:";

pub(crate) fn hash_verification_identifier<P>(
    database: &AuthrDatabase<P>,
    identifier: &str,
) -> String
where
    P: Send + Sync + 'static,
{
    if identifier.starts_with(HASHED_IDENTIFIER_PREFIX) {
        identifier.to_owned()
    } else {
        format!(
            "{HASHED_IDENTIFIER_PREFIX}{}",
            database.hash_verification_identifier(identifier)
        )
    }
}

// -------------------- Query Builder Macro for Concrete DBs --------------------

fn push_quoted_ident<'a, DB: sqlx::Database>(builder: &mut QueryBuilder<'a, DB>, ident: &str) {
    builder.push('"');
    builder.push(ident.replace('"', "\"\""));
    builder.push('"');
}

// Dispatch a `QueryBuilder<'_, DB>` closure across enabled concrete pools.
macro_rules! on_pool_execute {
    ($pool:expr, |$qb:ident| $build_stmt:expr) => {{
        match $pool {
            #[cfg(feature = "mysql")]
            SqlxPool::Mysql(pool) => {
                let mut $qb = QueryBuilder::<MySql>::new("");
                $build_stmt;
                $qb.build().execute(pool).await?
            }
            #[cfg(feature = "postgres")]
            SqlxPool::Postgres(pool) => {
                let mut $qb = QueryBuilder::<Postgres>::new("");
                $build_stmt;
                $qb.build().execute(pool).await?
            }
            #[cfg(feature = "sqlite")]
            SqlxPool::Sqlite(pool) => {
                let mut $qb = QueryBuilder::<Sqlite>::new("");
                $build_stmt;
                $qb.build().execute(pool).await?
            }
        }
    }};
}

// Cleaner helper macro that builds + runs SELECT optional / SELECT all per concrete backend.
macro_rules! run_select_optional {
    ($pool:expr, $schema:expr, $mapper:expr, |$qb:ident| $build_sql:expr) => {{
        match $pool {
            #[cfg(feature = "mysql")]
            SqlxPool::Mysql(pool) => {
                let mut $qb = QueryBuilder::<MySql>::new("");
                $build_sql;
                let row: Option<MySqlRow> = $qb.build().fetch_optional(pool).await?;
                row.map(|r| $mapper(&r, $schema)).transpose()?
            }
            #[cfg(feature = "postgres")]
            SqlxPool::Postgres(pool) => {
                let mut $qb = QueryBuilder::<Postgres>::new("");
                $build_sql;
                let row: Option<PgRow> = $qb.build().fetch_optional(pool).await?;
                row.map(|r| $mapper(&r, $schema)).transpose()?
            }
            #[cfg(feature = "sqlite")]
            SqlxPool::Sqlite(pool) => {
                let mut $qb = QueryBuilder::<Sqlite>::new("");
                $build_sql;
                let row: Option<SqliteRow> = $qb.build().fetch_optional(pool).await?;
                row.map(|r| $mapper(&r, $schema)).transpose()?
            }
        }
    }};
}

macro_rules! run_select_all {
    ($pool:expr, $schema:expr, $mapper:expr, |$qb:ident| $build_sql:expr) => {{
        match $pool {
            #[cfg(feature = "mysql")]
            SqlxPool::Mysql(pool) => {
                let mut $qb = QueryBuilder::<MySql>::new("");
                $build_sql;
                let rows: Vec<MySqlRow> = $qb.build().fetch_all(pool).await?;
                rows.into_iter()
                    .map(|r| $mapper(&r, $schema))
                    .collect::<Result<Vec<_>, _>>()?
            }
            #[cfg(feature = "postgres")]
            SqlxPool::Postgres(pool) => {
                let mut $qb = QueryBuilder::<Postgres>::new("");
                $build_sql;
                let rows: Vec<PgRow> = $qb.build().fetch_all(pool).await?;
                rows.into_iter()
                    .map(|r| $mapper(&r, $schema))
                    .collect::<Result<Vec<_>, _>>()?
            }
            #[cfg(feature = "sqlite")]
            SqlxPool::Sqlite(pool) => {
                let mut $qb = QueryBuilder::<Sqlite>::new("");
                $build_sql;
                let rows: Vec<SqliteRow> = $qb.build().fetch_all(pool).await?;
                rows.into_iter()
                    .map(|r| $mapper(&r, $schema))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
    }};
}

macro_rules! run_consume_tx {
    (
        pool: $pool:expr,
        table: $table:expr,
        cols: [$($col:expr),+ $(,)?],
        where_col: $where_col:expr,
        where_val: $where_val:expr,
        id_col: $id_col:expr,
        map_row: |$row:ident| $map_expr:expr
    ) => {{
        macro_rules! exec_for_db {
            ($db:ty, $row_ty:ty, $pool_ref:expr) => {{
                let mut tx = $pool_ref.begin().await?;

                let mut qb = QueryBuilder::<$db>::new("SELECT ");
                let cols_slice: &[&str] = &[$($col),+];
                for (idx, col) in cols_slice.iter().enumerate() {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, $table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, $where_col);
                qb.push(" = ");
                qb.push_bind($where_val);

                let Some($row): Option<$row_ty> = qb.build().fetch_optional(&mut *tx).await? else {
                    tx.rollback().await?;
                    return Ok(None);
                };

                let mapped = match (|| -> Result<_, DatabaseOperationsError> { $map_expr })() {
                    Ok(val) => val,
                    Err(err) => {
                        let _ = tx.rollback().await;
                        return Err(err);
                    }
                };

                let record_id = mapped.id.to_string();

                let mut del = QueryBuilder::<$db>::new("DELETE FROM ");
                push_quoted_ident(&mut del, $table);
                del.push(" WHERE ");
                push_quoted_ident(&mut del, $id_col);
                del.push(" = ");
                del.push_bind(record_id);
                del.build().execute(&mut *tx).await?;

                tx.commit().await?;
                Ok(Some(mapped))
            }};
        }

        match $pool {
            #[cfg(feature = "mysql")]
            SqlxPool::Mysql(pool) => exec_for_db!(MySql, MySqlRow, pool),
            #[cfg(feature = "postgres")]
            SqlxPool::Postgres(pool) => exec_for_db!(Postgres, PgRow, pool),
            #[cfg(feature = "sqlite")]
            SqlxPool::Sqlite(pool) => exec_for_db!(Sqlite, SqliteRow, pool),
        }
    }};
}

// -------------------- AuthDatabaseOperations --------------------

#[async_trait]
impl AuthDatabaseOperations for AuthrDatabase<SqlxPool> {
    // -------------------- Users --------------------

    async fn create_user(&self, mut user_data: User) -> Result<User, DatabaseOperationsError> {
        let now = Utc::now();
        user_data.created_at = now;
        user_data.updated_at = now;

        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;

        on_pool_execute!(self.pool(), |qb| {
            qb.push("INSERT INTO ");
            push_quoted_ident(&mut qb, &u.table);
            qb.push(" (");
            for (idx, col) in [
                &u.id,
                &u.name,
                &u.email,
                &u.email_verified,
                &u.image,
                &u.created_at,
                &u.updated_at,
            ]
            .iter()
            .enumerate()
            {
                if idx > 0 {
                    qb.push(", ");
                }
                push_quoted_ident(&mut qb, col);
            }
            qb.push(") VALUES (");
            qb.push_bind(user_data.id.to_string());
            qb.push(", ");
            qb.push_bind(&user_data.name);
            qb.push(", ");
            qb.push_bind(&user_data.email);
            qb.push(", ");
            qb.push_bind(bool_to_flag(user_data.email_verified));
            qb.push(", ");
            qb.push_bind(&user_data.image);
            qb.push(", ");
            qb.push_bind(to_naive(user_data.created_at));
            qb.push(", ");
            qb.push_bind(to_naive(user_data.updated_at));
            qb.push(")");
        });

        Ok(user_data)
    }

    async fn create_user_with_credential(
        &self,
        user_data: User,
        password_hash: String,
    ) -> Result<User, DatabaseOperationsError> {
        let account_data = Account::new_credential(user_data.id, password_hash);
        self.create_user_with_account(user_data, account_data).await
    }

    async fn create_user_with_social_account(
        &self,
        user_data: User,
        provider_id: String,
        account_id: String,
        access_token: Option<String>,
        refresh_token: Option<String>,
        access_token_expires_at: Option<DateTime<Utc>>,
        refresh_token_expires_at: Option<DateTime<Utc>>,
        scope: Option<String>,
        id_token: Option<String>,
    ) -> Result<User, DatabaseOperationsError> {
        let account_data = Account::new_social(
            user_data.id,
            provider_id,
            account_id,
            access_token,
            refresh_token,
            access_token_expires_at,
            refresh_token_expires_at,
            scope,
            id_token,
        );
        self.create_user_with_account(user_data, account_data).await
    }

    async fn create_user_with_account(
        &self,
        mut user_data: User,
        mut account_data: Account,
    ) -> Result<User, DatabaseOperationsError> {
        if user_data.id != account_data.user_id {
            return Err(DatabaseOperationsError::InvalidData(
                "account.user_id must match user.id".to_owned(),
            ));
        }

        let now = Utc::now();
        user_data.created_at = now;
        user_data.updated_at = now;
        account_data.created_at = now;
        account_data.updated_at = now;

        let access_token = encrypt_optional(self.secrets(), account_data.access_token.as_deref())?;
        let refresh_token =
            encrypt_optional(self.secrets(), account_data.refresh_token.as_deref())?;
        let id_token = encrypt_optional(self.secrets(), account_data.id_token.as_deref())?;

        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;
        let a = &schema.account;

        macro_rules! insert_both_in_tx {
            ($tx:ident, $db_ty:ty) => {{
                let mut user_qb = QueryBuilder::<$db_ty>::new("INSERT INTO ");
                push_quoted_ident(&mut user_qb, &u.table);
                user_qb.push(" (");
                for (idx, col) in [
                    &u.id,
                    &u.name,
                    &u.email,
                    &u.email_verified,
                    &u.image,
                    &u.created_at,
                    &u.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        user_qb.push(", ");
                    }
                    push_quoted_ident(&mut user_qb, col);
                }
                user_qb.push(") VALUES (");
                user_qb.push_bind(user_data.id.to_string());
                user_qb.push(", ");
                user_qb.push_bind(&user_data.name);
                user_qb.push(", ");
                user_qb.push_bind(&user_data.email);
                user_qb.push(", ");
                user_qb.push_bind(bool_to_flag(user_data.email_verified));
                user_qb.push(", ");
                user_qb.push_bind(&user_data.image);
                user_qb.push(", ");
                user_qb.push_bind(to_naive(user_data.created_at));
                user_qb.push(", ");
                user_qb.push_bind(to_naive(user_data.updated_at));
                user_qb.push(")");
                user_qb.build().execute(&mut *$tx).await?;

                let mut acc_qb = QueryBuilder::<$db_ty>::new("INSERT INTO ");
                push_quoted_ident(&mut acc_qb, &a.table);
                acc_qb.push(" (");
                for (idx, col) in [
                    &a.id,
                    &a.user_id,
                    &a.account_id,
                    &a.provider_id,
                    &a.access_token,
                    &a.refresh_token,
                    &a.access_token_expires_at,
                    &a.refresh_token_expires_at,
                    &a.scope,
                    &a.id_token,
                    &a.password_hash,
                    &a.created_at,
                    &a.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        acc_qb.push(", ");
                    }
                    push_quoted_ident(&mut acc_qb, col);
                }
                acc_qb.push(") VALUES (");
                acc_qb.push_bind(account_data.id.to_string());
                acc_qb.push(", ");
                acc_qb.push_bind(account_data.user_id.to_string());
                acc_qb.push(", ");
                acc_qb.push_bind(&account_data.account_id);
                acc_qb.push(", ");
                acc_qb.push_bind(&account_data.provider_id);
                acc_qb.push(", ");
                acc_qb.push_bind(&access_token);
                acc_qb.push(", ");
                acc_qb.push_bind(&refresh_token);
                acc_qb.push(", ");
                acc_qb.push_bind(account_data.access_token_expires_at.map(to_naive));
                acc_qb.push(", ");
                acc_qb.push_bind(account_data.refresh_token_expires_at.map(to_naive));
                acc_qb.push(", ");
                acc_qb.push_bind(&account_data.scope);
                acc_qb.push(", ");
                acc_qb.push_bind(&id_token);
                acc_qb.push(", ");
                acc_qb.push_bind(&account_data.password_hash);
                acc_qb.push(", ");
                acc_qb.push_bind(to_naive(account_data.created_at));
                acc_qb.push(", ");
                acc_qb.push_bind(to_naive(account_data.updated_at));
                acc_qb.push(")");
                acc_qb.build().execute(&mut *$tx).await?;
            }};
        }

        match self.pool() {
            #[cfg(feature = "mysql")]
            SqlxPool::Mysql(pool) => {
                let mut tx = pool.begin().await?;
                insert_both_in_tx!(tx, MySql);
                tx.commit().await?;
            }
            #[cfg(feature = "postgres")]
            SqlxPool::Postgres(pool) => {
                let mut tx = pool.begin().await?;
                insert_both_in_tx!(tx, Postgres);
                tx.commit().await?;
            }
            #[cfg(feature = "sqlite")]
            SqlxPool::Sqlite(pool) => {
                let mut tx = pool.begin().await?;
                insert_both_in_tx!(tx, Sqlite);
                tx.commit().await?;
            }
        }

        Ok(user_data)
    }

    async fn find_user_by_id(
        &self,
        user_id: &str,
    ) -> Result<Option<User>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, s| { user_row_from_row(r, s).and_then(map_user) },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &u.id,
                    &u.name,
                    &u.email,
                    &u.email_verified,
                    &u.image,
                    &u.created_at,
                    &u.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &u.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &u.id);
                qb.push(" = ");
                qb.push_bind(user_id);
            }
        );

        Ok(row)
    }

    async fn find_user_by_email(
        &self,
        email_value: &str,
    ) -> Result<Option<User>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, s| { user_row_from_row(r, s).and_then(map_user) },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &u.id,
                    &u.name,
                    &u.email,
                    &u.email_verified,
                    &u.image,
                    &u.created_at,
                    &u.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &u.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &u.email);
                qb.push(" = ");
                qb.push_bind(email_value);
            }
        );

        Ok(row)
    }

    async fn update_user(
        &self,
        mut user_data: User,
    ) -> Result<Option<User>, DatabaseOperationsError> {
        user_data.updated_at = Utc::now();
        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("UPDATE ");
            push_quoted_ident(&mut qb, &u.table);
            qb.push(" SET ");
            push_quoted_ident(&mut qb, &u.name);
            qb.push(" = ");
            qb.push_bind(&user_data.name);
            qb.push(", ");
            push_quoted_ident(&mut qb, &u.email);
            qb.push(" = ");
            qb.push_bind(&user_data.email);
            qb.push(", ");
            push_quoted_ident(&mut qb, &u.email_verified);
            qb.push(" = ");
            qb.push_bind(bool_to_flag(user_data.email_verified));
            qb.push(", ");
            push_quoted_ident(&mut qb, &u.image);
            qb.push(" = ");
            qb.push_bind(&user_data.image);
            qb.push(", ");
            push_quoted_ident(&mut qb, &u.updated_at);
            qb.push(" = ");
            qb.push_bind(to_naive(user_data.updated_at));
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &u.id);
            qb.push(" = ");
            qb.push_bind(user_data.id.to_string());
        });

        Ok((res.rows_affected() > 0).then_some(user_data))
    }

    async fn delete_user_by_id(&self, user_id: &str) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &u.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &u.id);
            qb.push(" = ");
            qb.push_bind(user_id);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn delete_user_by_email(
        &self,
        email_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let u = &schema.user;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &u.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &u.email);
            qb.push(" = ");
            qb.push_bind(email_value);
        });

        Ok(res.rows_affected() > 0)
    }

    // -------------------- Sessions --------------------

    async fn create_session(
        &self,
        mut session_data: Session,
        lifetime: Duration,
    ) -> Result<Session, DatabaseOperationsError> {
        let raw_token = session_data.token.clone();
        session_data.token = self.hash_session_token(&raw_token);

        let now = Utc::now();
        session_data.created_at = now;
        session_data.updated_at = now;
        session_data.expires_at = now + lifetime;

        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        on_pool_execute!(self.pool(), |qb| {
            qb.push("INSERT INTO ");
            push_quoted_ident(&mut qb, &s.table);
            qb.push(" (");
            for (idx, col) in [
                &s.id,
                &s.user_id,
                &s.token_hash,
                &s.expires_at,
                &s.ip_address,
                &s.user_agent,
                &s.created_at,
                &s.updated_at,
            ]
            .iter()
            .enumerate()
            {
                if idx > 0 {
                    qb.push(", ");
                }
                push_quoted_ident(&mut qb, col);
            }
            qb.push(") VALUES (");
            qb.push_bind(session_data.id.to_string());
            qb.push(", ");
            qb.push_bind(session_data.user_id.to_string());
            qb.push(", ");
            qb.push_bind(&session_data.token);
            qb.push(", ");
            qb.push_bind(to_naive(session_data.expires_at));
            qb.push(", ");
            qb.push_bind(&session_data.ip_address);
            qb.push(", ");
            qb.push_bind(&session_data.user_agent);
            qb.push(", ");
            qb.push_bind(to_naive(session_data.created_at));
            qb.push(", ");
            qb.push_bind(to_naive(session_data.updated_at));
            qb.push(")");
        });

        session_data.token = raw_token;
        Ok(session_data)
    }

    async fn find_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<Session>, DatabaseOperationsError> {
        let token_hash = self.hash_session_token(raw_token);
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, sch| {
                session_row_from_row(r, sch).and_then(|row| map_session(row, Some(raw_token)))
            },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &s.id,
                    &s.user_id,
                    &s.token_hash,
                    &s.expires_at,
                    &s.ip_address,
                    &s.user_agent,
                    &s.created_at,
                    &s.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &s.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &s.token_hash);
                qb.push(" = ");
                qb.push_bind(&token_hash);
            }
        );

        Ok(row)
    }

    async fn find_sessions_by_user_id(
        &self,
        user_id_value: &str,
    ) -> Result<Vec<Session>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let rows = run_select_all!(
            self.pool(),
            &schema,
            |r, sch| { session_row_from_row(r, sch).and_then(|row| map_session(row, None)) },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &s.id,
                    &s.user_id,
                    &s.token_hash,
                    &s.expires_at,
                    &s.ip_address,
                    &s.user_agent,
                    &s.created_at,
                    &s.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &s.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &s.user_id);
                qb.push(" = ");
                qb.push_bind(user_id_value);
            }
        );

        Ok(rows)
    }

    async fn find_other_sessions(
        &self,
        user_id_value: &str,
        session_id_value: &str,
    ) -> Result<Vec<Session>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let rows = run_select_all!(
            self.pool(),
            &schema,
            |r, sch| { session_row_from_row(r, sch).and_then(|row| map_session(row, None)) },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &s.id,
                    &s.user_id,
                    &s.token_hash,
                    &s.expires_at,
                    &s.ip_address,
                    &s.user_agent,
                    &s.created_at,
                    &s.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &s.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &s.user_id);
                qb.push(" = ");
                qb.push_bind(user_id_value);
                qb.push(" AND ");
                push_quoted_ident(&mut qb, &s.id);
                qb.push(" <> ");
                qb.push_bind(session_id_value);
            }
        );

        Ok(rows)
    }

    async fn update_session(
        &self,
        mut session_data: Session,
    ) -> Result<Option<Session>, DatabaseOperationsError> {
        session_data.updated_at = Utc::now();
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("UPDATE ");
            push_quoted_ident(&mut qb, &s.table);
            qb.push(" SET ");
            push_quoted_ident(&mut qb, &s.expires_at);
            qb.push(" = ");
            qb.push_bind(to_naive(session_data.expires_at));
            qb.push(", ");
            push_quoted_ident(&mut qb, &s.ip_address);
            qb.push(" = ");
            qb.push_bind(&session_data.ip_address);
            qb.push(", ");
            push_quoted_ident(&mut qb, &s.user_agent);
            qb.push(" = ");
            qb.push_bind(&session_data.user_agent);
            qb.push(", ");
            push_quoted_ident(&mut qb, &s.updated_at);
            qb.push(" = ");
            qb.push_bind(to_naive(session_data.updated_at));
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &s.id);
            qb.push(" = ");
            qb.push_bind(session_data.id.to_string());
        });

        Ok((res.rows_affected() > 0).then_some(session_data))
    }

    async fn delete_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let token_hash = self.hash_session_token(raw_token);
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &s.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &s.token_hash);
            qb.push(" = ");
            qb.push_bind(&token_hash);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn delete_user_sessions(
        &self,
        user_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &s.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &s.user_id);
            qb.push(" = ");
            qb.push_bind(user_id_value);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn delete_other_sessions(
        &self,
        user_id_value: &str,
        session_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &s.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &s.user_id);
            qb.push(" = ");
            qb.push_bind(user_id_value);
            qb.push(" AND ");
            push_quoted_ident(&mut qb, &s.id);
            qb.push(" <> ");
            qb.push_bind(session_id_value);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn consume_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<Session>, DatabaseOperationsError> {
        let token_hash = self.hash_session_token(raw_token);
        let schema = AuthDatabaseSchema::new();
        let s = &schema.session;

        run_consume_tx! {
            pool: self.pool(),
            table: &s.table,
            cols: [
                &s.id,
                &s.user_id,
                &s.token_hash,
                &s.expires_at,
                &s.ip_address,
                &s.user_agent,
                &s.created_at,
                &s.updated_at,
            ],
            where_col: &s.token_hash,
            where_val: &token_hash,
            id_col: &s.id,
            map_row: |row| session_row_from_row(&row, &schema).and_then(|r| map_session(r, Some(raw_token)))
        }
    }

    // -------------------- Accounts --------------------

    async fn create_account(
        &self,
        mut account_data: Account,
    ) -> Result<Account, DatabaseOperationsError> {
        let now = Utc::now();
        account_data.created_at = now;
        account_data.updated_at = now;

        let access_token = encrypt_optional(self.secrets(), account_data.access_token.as_deref())?;
        let refresh_token =
            encrypt_optional(self.secrets(), account_data.refresh_token.as_deref())?;
        let id_token = encrypt_optional(self.secrets(), account_data.id_token.as_deref())?;

        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        on_pool_execute!(self.pool(), |qb| {
            qb.push("INSERT INTO ");
            push_quoted_ident(&mut qb, &a.table);
            qb.push(" (");
            for (idx, col) in [
                &a.id,
                &a.user_id,
                &a.account_id,
                &a.provider_id,
                &a.access_token,
                &a.refresh_token,
                &a.access_token_expires_at,
                &a.refresh_token_expires_at,
                &a.scope,
                &a.id_token,
                &a.password_hash,
                &a.created_at,
                &a.updated_at,
            ]
            .iter()
            .enumerate()
            {
                if idx > 0 {
                    qb.push(", ");
                }
                push_quoted_ident(&mut qb, col);
            }
            qb.push(") VALUES (");
            qb.push_bind(account_data.id.to_string());
            qb.push(", ");
            qb.push_bind(account_data.user_id.to_string());
            qb.push(", ");
            qb.push_bind(&account_data.account_id);
            qb.push(", ");
            qb.push_bind(&account_data.provider_id);
            qb.push(", ");
            qb.push_bind(&access_token);
            qb.push(", ");
            qb.push_bind(&refresh_token);
            qb.push(", ");
            qb.push_bind(account_data.access_token_expires_at.map(to_naive));
            qb.push(", ");
            qb.push_bind(account_data.refresh_token_expires_at.map(to_naive));
            qb.push(", ");
            qb.push_bind(&account_data.scope);
            qb.push(", ");
            qb.push_bind(&id_token);
            qb.push(", ");
            qb.push_bind(&account_data.password_hash);
            qb.push(", ");
            qb.push_bind(to_naive(account_data.created_at));
            qb.push(", ");
            qb.push_bind(to_naive(account_data.updated_at));
            qb.push(")");
        });

        Ok(account_data)
    }

    async fn find_account_by_id(
        &self,
        account_id_value: &str,
    ) -> Result<Option<Account>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, sch| {
                account_row_from_row(r, sch).and_then(|row| map_account(row, self.secrets()))
            },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &a.id,
                    &a.user_id,
                    &a.account_id,
                    &a.provider_id,
                    &a.access_token,
                    &a.refresh_token,
                    &a.access_token_expires_at,
                    &a.refresh_token_expires_at,
                    &a.scope,
                    &a.id_token,
                    &a.password_hash,
                    &a.created_at,
                    &a.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &a.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &a.id);
                qb.push(" = ");
                qb.push_bind(account_id_value);
            }
        );

        Ok(row)
    }

    async fn find_account_by_provider(
        &self,
        provider_id_value: &str,
        account_id_value: &str,
    ) -> Result<Option<Account>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, sch| {
                account_row_from_row(r, sch).and_then(|row| map_account(row, self.secrets()))
            },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &a.id,
                    &a.user_id,
                    &a.account_id,
                    &a.provider_id,
                    &a.access_token,
                    &a.refresh_token,
                    &a.access_token_expires_at,
                    &a.refresh_token_expires_at,
                    &a.scope,
                    &a.id_token,
                    &a.password_hash,
                    &a.created_at,
                    &a.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &a.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &a.provider_id);
                qb.push(" = ");
                qb.push_bind(provider_id_value);
                qb.push(" AND ");
                push_quoted_ident(&mut qb, &a.account_id);
                qb.push(" = ");
                qb.push_bind(account_id_value);
            }
        );

        Ok(row)
    }

    async fn find_accounts_by_user_id(
        &self,
        user_id_value: &str,
    ) -> Result<Vec<Account>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        let rows = run_select_all!(
            self.pool(),
            &schema,
            |r, sch| {
                account_row_from_row(r, sch).and_then(|row| map_account(row, self.secrets()))
            },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &a.id,
                    &a.user_id,
                    &a.account_id,
                    &a.provider_id,
                    &a.access_token,
                    &a.refresh_token,
                    &a.access_token_expires_at,
                    &a.refresh_token_expires_at,
                    &a.scope,
                    &a.id_token,
                    &a.password_hash,
                    &a.created_at,
                    &a.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &a.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &a.user_id);
                qb.push(" = ");
                qb.push_bind(user_id_value);
            }
        );

        Ok(rows)
    }

    async fn update_account(
        &self,
        mut account_data: Account,
    ) -> Result<Option<Account>, DatabaseOperationsError> {
        account_data.updated_at = Utc::now();

        let access_token = encrypt_optional(self.secrets(), account_data.access_token.as_deref())?;
        let refresh_token =
            encrypt_optional(self.secrets(), account_data.refresh_token.as_deref())?;
        let id_token = encrypt_optional(self.secrets(), account_data.id_token.as_deref())?;

        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("UPDATE ");
            push_quoted_ident(&mut qb, &a.table);
            qb.push(" SET ");
            push_quoted_ident(&mut qb, &a.user_id);
            qb.push(" = ");
            qb.push_bind(account_data.user_id.to_string());
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.account_id);
            qb.push(" = ");
            qb.push_bind(&account_data.account_id);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.provider_id);
            qb.push(" = ");
            qb.push_bind(&account_data.provider_id);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.access_token);
            qb.push(" = ");
            qb.push_bind(&access_token);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.refresh_token);
            qb.push(" = ");
            qb.push_bind(&refresh_token);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.access_token_expires_at);
            qb.push(" = ");
            qb.push_bind(account_data.access_token_expires_at.map(to_naive));
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.refresh_token_expires_at);
            qb.push(" = ");
            qb.push_bind(account_data.refresh_token_expires_at.map(to_naive));
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.scope);
            qb.push(" = ");
            qb.push_bind(&account_data.scope);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.id_token);
            qb.push(" = ");
            qb.push_bind(&id_token);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.password_hash);
            qb.push(" = ");
            qb.push_bind(&account_data.password_hash);
            qb.push(", ");
            push_quoted_ident(&mut qb, &a.updated_at);
            qb.push(" = ");
            qb.push_bind(to_naive(account_data.updated_at));
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &a.id);
            qb.push(" = ");
            qb.push_bind(account_data.id.to_string());
        });

        Ok((res.rows_affected() > 0).then_some(account_data))
    }

    async fn delete_account_by_id(
        &self,
        account_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &a.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &a.id);
            qb.push(" = ");
            qb.push_bind(account_id_value);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn delete_accounts_by_user_id(
        &self,
        user_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let a = &schema.account;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &a.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &a.user_id);
            qb.push(" = ");
            qb.push_bind(user_id_value);
        });

        Ok(res.rows_affected() > 0)
    }

    // -------------------- Verifications --------------------

    async fn create_verification(
        &self,
        mut verification_data: Verification,
    ) -> Result<Verification, DatabaseOperationsError> {
        verification_data.identifier =
            hash_verification_identifier(self, &verification_data.identifier);
        let encrypted_value = self.encrypt(&verification_data.value)?;

        let now = Utc::now();
        verification_data.created_at = now;
        verification_data.updated_at = now;

        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        on_pool_execute!(self.pool(), |qb| {
            qb.push("INSERT INTO ");
            push_quoted_ident(&mut qb, &v.table);
            qb.push(" (");
            for (idx, col) in [
                &v.id,
                &v.identifier,
                &v.value,
                &v.expires_at,
                &v.created_at,
                &v.updated_at,
            ]
            .iter()
            .enumerate()
            {
                if idx > 0 {
                    qb.push(", ");
                }
                push_quoted_ident(&mut qb, col);
            }
            qb.push(") VALUES (");
            qb.push_bind(verification_data.id.to_string());
            qb.push(", ");
            qb.push_bind(&verification_data.identifier);
            qb.push(", ");
            qb.push_bind(&encrypted_value);
            qb.push(", ");
            qb.push_bind(to_naive(verification_data.expires_at));
            qb.push(", ");
            qb.push_bind(to_naive(verification_data.created_at));
            qb.push(", ");
            qb.push_bind(to_naive(verification_data.updated_at));
            qb.push(")");
        });

        Ok(verification_data)
    }

    async fn find_verification_by_id(
        &self,
        verification_id: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, sch| {
                verification_row_from_row(r, sch)
                    .and_then(|row| map_verification(row, self.secrets()))
            },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &v.id,
                    &v.identifier,
                    &v.value,
                    &v.expires_at,
                    &v.created_at,
                    &v.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &v.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &v.id);
                qb.push(" = ");
                qb.push_bind(verification_id);
            }
        );

        Ok(row)
    }

    async fn find_verification_by_identifier(
        &self,
        identifier_value: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let identifier_hash = hash_verification_identifier(self, identifier_value);
        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        let row = run_select_optional!(
            self.pool(),
            &schema,
            |r, sch| {
                verification_row_from_row(r, sch)
                    .and_then(|row| map_verification(row, self.secrets()))
            },
            |qb| {
                qb.push("SELECT ");
                for (idx, col) in [
                    &v.id,
                    &v.identifier,
                    &v.value,
                    &v.expires_at,
                    &v.created_at,
                    &v.updated_at,
                ]
                .iter()
                .enumerate()
                {
                    if idx > 0 {
                        qb.push(", ");
                    }
                    push_quoted_ident(&mut qb, col);
                }
                qb.push(" FROM ");
                push_quoted_ident(&mut qb, &v.table);
                qb.push(" WHERE ");
                push_quoted_ident(&mut qb, &v.identifier);
                qb.push(" = ");
                qb.push_bind(&identifier_hash);
            }
        );

        Ok(row)
    }

    async fn update_verification(
        &self,
        mut verification_data: Verification,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        verification_data.identifier =
            hash_verification_identifier(self, &verification_data.identifier);
        let encrypted_value = self.encrypt(&verification_data.value)?;
        verification_data.updated_at = Utc::now();

        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("UPDATE ");
            push_quoted_ident(&mut qb, &v.table);
            qb.push(" SET ");
            push_quoted_ident(&mut qb, &v.identifier);
            qb.push(" = ");
            qb.push_bind(&verification_data.identifier);
            qb.push(", ");
            push_quoted_ident(&mut qb, &v.value);
            qb.push(" = ");
            qb.push_bind(&encrypted_value);
            qb.push(", ");
            push_quoted_ident(&mut qb, &v.expires_at);
            qb.push(" = ");
            qb.push_bind(to_naive(verification_data.expires_at));
            qb.push(", ");
            push_quoted_ident(&mut qb, &v.updated_at);
            qb.push(" = ");
            qb.push_bind(to_naive(verification_data.updated_at));
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &v.id);
            qb.push(" = ");
            qb.push_bind(verification_data.id.to_string());
        });

        Ok((res.rows_affected() > 0).then_some(verification_data))
    }

    async fn delete_verification_by_id(
        &self,
        verification_id: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &v.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &v.id);
            qb.push(" = ");
            qb.push_bind(verification_id);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn delete_verifications_by_identifier(
        &self,
        identifier_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let identifier_hash = hash_verification_identifier(self, identifier_value);
        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        let res = on_pool_execute!(self.pool(), |qb| {
            qb.push("DELETE FROM ");
            push_quoted_ident(&mut qb, &v.table);
            qb.push(" WHERE ");
            push_quoted_ident(&mut qb, &v.identifier);
            qb.push(" = ");
            qb.push_bind(&identifier_hash);
        });

        Ok(res.rows_affected() > 0)
    }

    async fn consume_verification(
        &self,
        identifier_value: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let identifier_hash = hash_verification_identifier(self, identifier_value);
        let schema = AuthDatabaseSchema::new();
        let v = &schema.verification;

        run_consume_tx! {
            pool: self.pool(),
            table: &v.table,
            cols: [
                &v.id,
                &v.identifier,
                &v.value,
                &v.expires_at,
                &v.created_at,
                &v.updated_at,
            ],
            where_col: &v.identifier,
            where_val: &identifier_hash,
            id_col: &v.id,
            map_row: |row| verification_row_from_row(&row, &schema).and_then(|row| map_verification(row, self.secrets()))
        }
    }
}
