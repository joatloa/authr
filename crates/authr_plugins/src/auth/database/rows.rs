use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::{Map, Value};
use sqlx::Row;
use uuid::Uuid;

#[cfg(feature = "mysql")]
use sqlx::mysql::MySqlRow;
#[cfg(feature = "postgres")]
use sqlx::postgres::PgRow;
#[cfg(feature = "sqlite")]
use sqlx::sqlite::SqliteRow;

use authr_core::{
    crypto::AuthrCrypto,
    store::{FieldSchema, FieldType},
};

use crate::{
    auth::{
        database::schema::{AccountColumns, SessionColumns, UserColumns, VerificationColumns},
        types::{Account, Session, User, Verification},
    },
    common::{AnyRow, DatabaseOperationsError, on_row},
};

// -------------------- Row Extraction --------------------

pub(crate) trait RowExt {
    fn col_string(&self, column: &str) -> Result<String, sqlx::Error>;
    fn col_opt_string(&self, column: &str) -> Result<Option<String>, sqlx::Error>;
    fn col_bool_flag(&self, column: &str) -> Result<i16, sqlx::Error>;
    fn col_naive(&self, column: &str) -> Result<NaiveDateTime, sqlx::Error>;
    fn col_opt_naive(&self, column: &str) -> Result<Option<NaiveDateTime>, sqlx::Error>;
    fn col_field(&self, field: &FieldSchema) -> Result<Value, sqlx::Error>;
}

macro_rules! impl_row_ext {
    ($row:ty) => {
        impl RowExt for $row {
            fn col_string(&self, column: &str) -> Result<String, sqlx::Error> {
                self.try_get(column)
            }

            fn col_opt_string(&self, column: &str) -> Result<Option<String>, sqlx::Error> {
                self.try_get(column)
            }

            fn col_bool_flag(&self, column: &str) -> Result<i16, sqlx::Error> {
                self.try_get(column)
            }

            fn col_naive(&self, column: &str) -> Result<NaiveDateTime, sqlx::Error> {
                self.try_get(column)
            }

            fn col_opt_naive(&self, column: &str) -> Result<Option<NaiveDateTime>, sqlx::Error> {
                self.try_get(column)
            }

            fn col_field(&self, field: &FieldSchema) -> Result<Value, sqlx::Error> {
                let column = field.column();

                match field.field_type() {
                    FieldType::String => self
                        .try_get::<Option<String>, _>(column)
                        .map(|value| value.map(Value::String).unwrap_or(Value::Null)),

                    FieldType::Integer => self.try_get::<Option<i64>, _>(column).map(|value| {
                        value
                            .map(|value| Value::Number(value.into()))
                            .unwrap_or(Value::Null)
                    }),

                    FieldType::Float => self
                        .try_get::<Option<f64>, _>(column)
                        .map(|value| match value {
                            Some(value) => serde_json::Number::from_f64(value)
                                .map(Value::Number)
                                .ok_or_else(|| sqlx::Error::ColumnDecode {
                                    index: column.to_owned(),
                                    source: "non-finite float cannot be represented as JSON".into(),
                                }),
                            None => Ok(Value::Null),
                        })
                        .and_then(|value| value),

                    FieldType::Boolean => self.try_get::<Option<i16>, _>(column).map(|value| {
                        value
                            .map(|value| Value::Bool(value != 0))
                            .unwrap_or(Value::Null)
                    }),

                    FieldType::DateTime => {
                        self.try_get::<Option<NaiveDateTime>, _>(column)
                            .map(|value| {
                                value
                                    .map(|value| {
                                        Value::String(
                                            value.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                                        )
                                    })
                                    .unwrap_or(Value::Null)
                            })
                    }

                    FieldType::Json => {
                        self.try_get::<Option<String>, _>(column)
                            .and_then(|value| match value {
                                Some(value) => serde_json::from_str(&value).map_err(|error| {
                                    sqlx::Error::ColumnDecode {
                                        index: column.to_owned(),
                                        source: Box::new(error),
                                    }
                                }),
                                None => Ok(Value::Null),
                            })
                    }

                    FieldType::Bytes => {
                        self.try_get::<Option<Vec<u8>>, _>(column)
                            .map(|value| match value {
                                Some(bytes) => Value::Array(
                                    bytes
                                        .into_iter()
                                        .map(|byte| Value::Number(byte.into()))
                                        .collect(),
                                ),
                                None => Value::Null,
                            })
                    }
                }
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

// -------------------- Helpers --------------------

fn parse_uuid(value: String) -> Result<Uuid, DatabaseOperationsError> {
    Uuid::parse_str(&value).map_err(|error| DatabaseOperationsError::InvalidData(error.to_string()))
}

fn to_utc(value: NaiveDateTime) -> DateTime<Utc> {
    DateTime::from_naive_utc_and_offset(value, Utc)
}

fn additional_fields<R: RowExt>(
    row: &R,
    fields: &[FieldSchema],
) -> Result<Map<String, Value>, DatabaseOperationsError> {
    let mut additional_fields = Map::new();

    for field in fields.iter().filter(|field| field.is_returned()) {
        additional_fields.insert(field.name().to_owned(), row.col_field(field)?);
    }

    Ok(additional_fields)
}

// -------------------- Map Rows --------------------

pub(crate) fn user_from_row(
    row: &AnyRow,
    columns: &UserColumns,
) -> Result<User, DatabaseOperationsError> {
    on_row!(row, |row| Ok(User {
        id: parse_uuid(row.col_string(columns.id.column())?)?,
        name: row.col_string(columns.name.column())?,
        email: row.col_string(columns.email.column())?,
        email_verified: row.col_bool_flag(columns.email_verified.column())? != 0,
        image: row.col_opt_string(columns.image.column())?,
        created_at: to_utc(row.col_naive(columns.created_at.column())?),
        updated_at: to_utc(row.col_naive(columns.updated_at.column())?),
        additional_fields: additional_fields(row, &columns.additional_fields)?,
    }))
}

pub(crate) fn session_token_hash_from_row(
    row: &AnyRow,
    columns: &SessionColumns,
) -> Result<String, DatabaseOperationsError> {
    on_row!(row, |row| Ok(row.col_string(columns.token_hash.column())?))
}

pub(crate) fn session_from_row(
    row: &AnyRow,
    columns: &SessionColumns,
    raw_token: &str,
) -> Result<Session, DatabaseOperationsError> {
    on_row!(row, |row| Ok(Session {
        id: parse_uuid(row.col_string(columns.id.column())?)?,
        user_id: parse_uuid(row.col_string(columns.user_id.column())?)?,
        token: raw_token.to_owned(),
        expires_at: to_utc(row.col_naive(columns.expires_at.column())?),
        ip_address: row.col_opt_string(columns.ip_address.column())?,
        user_agent: row.col_opt_string(columns.user_agent.column())?,
        created_at: to_utc(row.col_naive(columns.created_at.column())?),
        updated_at: to_utc(row.col_naive(columns.updated_at.column())?),
        additional_fields: additional_fields(row, &columns.additional_fields)?,
    }))
}

pub(crate) fn account_from_row(
    row: &AnyRow,
    columns: &AccountColumns,
    crypto: &AuthrCrypto,
) -> Result<Account, DatabaseOperationsError> {
    on_row!(row, |row| {
        let access_token = row.col_opt_string(columns.access_token.column())?;
        let refresh_token = row.col_opt_string(columns.refresh_token.column())?;
        let id_token = row.col_opt_string(columns.id_token.column())?;

        Ok(Account {
            id: parse_uuid(row.col_string(columns.id.column())?)?,
            user_id: parse_uuid(row.col_string(columns.user_id.column())?)?,
            account_id: row.col_string(columns.account_id.column())?,
            provider_id: row.col_string(columns.provider_id.column())?,
            access_token: crypto.decrypt_optional(access_token.as_deref())?,
            refresh_token: crypto.decrypt_optional(refresh_token.as_deref())?,
            access_token_expires_at: row
                .col_opt_naive(columns.access_token_expires_at.column())?
                .map(to_utc),
            refresh_token_expires_at: row
                .col_opt_naive(columns.refresh_token_expires_at.column())?
                .map(to_utc),
            scope: row.col_opt_string(columns.scope.column())?,
            id_token: crypto.decrypt_optional(id_token.as_deref())?,
            password_hash: row.col_opt_string(columns.password_hash.column())?,
            created_at: to_utc(row.col_naive(columns.created_at.column())?),
            updated_at: to_utc(row.col_naive(columns.updated_at.column())?),
            additional_fields: additional_fields(row, &columns.additional_fields)?,
        })
    })
}

pub(crate) fn verification_from_row(
    row: &AnyRow,
    columns: &VerificationColumns,
    crypto: &AuthrCrypto,
) -> Result<Verification, DatabaseOperationsError> {
    on_row!(row, |row| {
        let value = row.col_string(columns.value.column())?;

        Ok(Verification {
            id: parse_uuid(row.col_string(columns.id.column())?)?,
            identifier: row.col_string(columns.identifier.column())?,
            value: crypto.decrypt(&value)?,
            expires_at: to_utc(row.col_naive(columns.expires_at.column())?),
            created_at: to_utc(row.col_naive(columns.created_at.column())?),
            updated_at: to_utc(row.col_naive(columns.updated_at.column())?),
            additional_fields: additional_fields(row, &columns.additional_fields)?,
        })
    })
}
