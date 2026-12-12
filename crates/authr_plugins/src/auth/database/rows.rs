use chrono::{DateTime, NaiveDateTime, Utc};
use sqlx::prelude::{FromRow, Row};
use uuid::Uuid;

#[cfg(feature = "mysql")]
use sqlx::mysql::MySqlRow;
#[cfg(feature = "postgres")]
use sqlx::postgres::PgRow;
#[cfg(feature = "sqlite")]
use sqlx::sqlite::SqliteRow;

use authr_core::crypto::AuthrSecrets;

use crate::{
    auth::{
        database::{
            AuthDatabaseSchema,
            sqlx::{decrypt_optional, decrypt_value},
        },
        types::{Account, Session, User, Verification},
    },
    common::DatabaseOperationsError,
};

// -------------------- Helpers --------------------

pub(crate) fn parse_uuid(
    value: String,
    field: &'static str,
) -> Result<Uuid, DatabaseOperationsError> {
    Uuid::parse_str(&value).map_err(|error| {
        DatabaseOperationsError::InvalidData(format!("invalid {field} UUID: {error}"))
    })
}

pub(crate) fn from_naive(value: NaiveDateTime) -> DateTime<Utc> {
    DateTime::from_naive_utc_and_offset(value, Utc)
}

pub(crate) fn to_naive(value: DateTime<Utc>) -> NaiveDateTime {
    value.naive_utc()
}

pub(crate) fn bool_to_flag(value: bool) -> i16 {
    if value { 1 } else { 0 }
}

// -------------------- Rows --------------------

#[derive(FromRow)]
pub(crate) struct UserRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) email: String,
    pub(crate) email_verified: i16,
    pub(crate) image: Option<String>,
    pub(crate) created_at: NaiveDateTime,
    pub(crate) updated_at: NaiveDateTime,
}

#[allow(unused)]
#[derive(FromRow)]
pub(crate) struct SessionRow {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) token_hash: String,
    pub(crate) expires_at: NaiveDateTime,
    pub(crate) ip_address: Option<String>,
    pub(crate) user_agent: Option<String>,
    pub(crate) created_at: NaiveDateTime,
    pub(crate) updated_at: NaiveDateTime,
}

#[derive(FromRow)]
pub(crate) struct AccountRow {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) account_id: String,
    pub(crate) provider_id: String,
    pub(crate) access_token: Option<String>,
    pub(crate) refresh_token: Option<String>,
    pub(crate) access_token_expires_at: Option<NaiveDateTime>,
    pub(crate) refresh_token_expires_at: Option<NaiveDateTime>,
    pub(crate) scope: Option<String>,
    pub(crate) id_token: Option<String>,
    pub(crate) password_hash: Option<String>,
    pub(crate) created_at: NaiveDateTime,
    pub(crate) updated_at: NaiveDateTime,
}

#[derive(FromRow)]
pub(crate) struct VerificationRow {
    pub(crate) id: String,
    pub(crate) identifier: String,
    pub(crate) value: String,
    pub(crate) expires_at: NaiveDateTime,
    pub(crate) created_at: NaiveDateTime,
    pub(crate) updated_at: NaiveDateTime,
}

// ---------- From Row

pub(crate) fn map_user(row: UserRow) -> Result<User, DatabaseOperationsError> {
    Ok(User {
        id: parse_uuid(row.id, "user")?,
        name: row.name,
        email: row.email,
        email_verified: row.email_verified != 0,
        image: row.image,
        created_at: from_naive(row.created_at),
        updated_at: from_naive(row.updated_at),
    })
}

pub(crate) fn map_session(
    row: SessionRow,
    raw_token: Option<&str>,
) -> Result<Session, DatabaseOperationsError> {
    Ok(Session {
        id: parse_uuid(row.id, "session")?,
        user_id: parse_uuid(row.user_id, "session user")?,
        token: raw_token.unwrap_or_default().to_owned(),
        expires_at: from_naive(row.expires_at),
        ip_address: row.ip_address,
        user_agent: row.user_agent,
        created_at: from_naive(row.created_at),
        updated_at: from_naive(row.updated_at),
    })
}

pub(crate) fn map_account(
    row: AccountRow,
    secrets: &AuthrSecrets,
) -> Result<Account, DatabaseOperationsError> {
    Ok(Account {
        id: parse_uuid(row.id, "account")?,
        user_id: parse_uuid(row.user_id, "account user")?,
        account_id: row.account_id,
        provider_id: row.provider_id,
        access_token: decrypt_optional(secrets, row.access_token)?,
        refresh_token: decrypt_optional(secrets, row.refresh_token)?,
        access_token_expires_at: row.access_token_expires_at.map(from_naive),
        refresh_token_expires_at: row.refresh_token_expires_at.map(from_naive),
        scope: row.scope,
        id_token: decrypt_optional(secrets, row.id_token)?,
        password_hash: row.password_hash,
        created_at: from_naive(row.created_at),
        updated_at: from_naive(row.updated_at),
    })
}

pub(crate) fn map_verification(
    row: VerificationRow,
    secrets: &AuthrSecrets,
) -> Result<Verification, DatabaseOperationsError> {
    Ok(Verification {
        id: parse_uuid(row.id, "verification")?,
        identifier: row.identifier,
        value: decrypt_value(secrets, &row.value)?,
        expires_at: from_naive(row.expires_at),
        created_at: from_naive(row.created_at),
        updated_at: from_naive(row.updated_at),
    })
}

// ---------- Into Row

// Helper to extract columns by dynamic schema column name from any concrete sqlx::Row type.
pub(crate) trait RowExt {
    fn col_string(&self, col: &str) -> Result<String, sqlx::Error>;
    fn col_opt_string(&self, col: &str) -> Result<Option<String>, sqlx::Error>;
    fn col_bool_flag(&self, col: &str) -> Result<i16, sqlx::Error>;
    fn col_naive(&self, col: &str) -> Result<NaiveDateTime, sqlx::Error>;
    fn col_opt_naive(&self, col: &str) -> Result<Option<NaiveDateTime>, sqlx::Error>;
}

macro_rules! impl_row_ext {
    ($row_ty:ty) => {
        impl RowExt for $row_ty {
            fn col_string(&self, col: &str) -> Result<String, sqlx::Error> {
                self.try_get(col)
            }

            fn col_opt_string(&self, col: &str) -> Result<Option<String>, sqlx::Error> {
                self.try_get(col)
            }

            fn col_bool_flag(&self, col: &str) -> Result<i16, sqlx::Error> {
                // Postgres SMALLINT is i16; SQLite/MySQL booleans/ints may decode as i16/i32/i64/bool.
                if let Ok(v) = self.try_get::<i16, _>(col) {
                    return Ok(v);
                }
                if let Ok(v) = self.try_get::<i32, _>(col) {
                    return Ok(v as i16);
                }
                if let Ok(v) = self.try_get::<i64, _>(col) {
                    return Ok(v as i16);
                }
                let b: bool = self.try_get(col)?;
                Ok(if b { 1 } else { 0 })
            }

            fn col_naive(&self, col: &str) -> Result<NaiveDateTime, sqlx::Error> {
                self.try_get(col)
            }

            fn col_opt_naive(&self, col: &str) -> Result<Option<NaiveDateTime>, sqlx::Error> {
                self.try_get(col)
            }
        }
    };
}

#[cfg(feature = "mysql")]
impl_row_ext!(MySqlRow);
#[cfg(feature = "postgres")]
impl_row_ext!(PgRow);
#[cfg(feature = "sqlite")]
impl_row_ext!(SqliteRow);

pub(crate) fn user_row_from_row<R: RowExt>(
    row: &R,
    schema: &AuthDatabaseSchema,
) -> Result<UserRow, DatabaseOperationsError> {
    let u = &schema.user;
    Ok(UserRow {
        id: row.col_string(&u.id)?,
        name: row.col_string(&u.name)?,
        email: row.col_string(&u.email)?,
        email_verified: row.col_bool_flag(&u.email_verified)?,
        image: row.col_opt_string(&u.image)?,
        created_at: row.col_naive(&u.created_at)?,
        updated_at: row.col_naive(&u.updated_at)?,
    })
}

pub(crate) fn session_row_from_row<R: RowExt>(
    row: &R,
    schema: &AuthDatabaseSchema,
) -> Result<SessionRow, DatabaseOperationsError> {
    let s = &schema.session;
    Ok(SessionRow {
        id: row.col_string(&s.id)?,
        user_id: row.col_string(&s.user_id)?,
        token_hash: row.col_string(&s.token_hash)?,
        expires_at: row.col_naive(&s.expires_at)?,
        ip_address: row.col_opt_string(&s.ip_address)?,
        user_agent: row.col_opt_string(&s.user_agent)?,
        created_at: row.col_naive(&s.created_at)?,
        updated_at: row.col_naive(&s.updated_at)?,
    })
}

pub(crate) fn account_row_from_row<R: RowExt>(
    row: &R,
    schema: &AuthDatabaseSchema,
) -> Result<AccountRow, DatabaseOperationsError> {
    let a = &schema.account;
    Ok(AccountRow {
        id: row.col_string(&a.id)?,
        user_id: row.col_string(&a.user_id)?,
        account_id: row.col_string(&a.account_id)?,
        provider_id: row.col_string(&a.provider_id)?,
        access_token: row.col_opt_string(&a.access_token)?,
        refresh_token: row.col_opt_string(&a.refresh_token)?,
        access_token_expires_at: row.col_opt_naive(&a.access_token_expires_at)?,
        refresh_token_expires_at: row.col_opt_naive(&a.refresh_token_expires_at)?,
        scope: row.col_opt_string(&a.scope)?,
        id_token: row.col_opt_string(&a.id_token)?,
        password_hash: row.col_opt_string(&a.password_hash)?,
        created_at: row.col_naive(&a.created_at)?,
        updated_at: row.col_naive(&a.updated_at)?,
    })
}

pub(crate) fn verification_row_from_row<R: RowExt>(
    row: &R,
    schema: &AuthDatabaseSchema,
) -> Result<VerificationRow, DatabaseOperationsError> {
    let v = &schema.verification;
    Ok(VerificationRow {
        id: row.col_string(&v.id)?,
        identifier: row.col_string(&v.identifier)?,
        value: row.col_string(&v.value)?,
        expires_at: row.col_naive(&v.expires_at)?,
        created_at: row.col_naive(&v.created_at)?,
        updated_at: row.col_naive(&v.updated_at)?,
    })
}
