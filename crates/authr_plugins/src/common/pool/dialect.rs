use chrono::{DateTime, NaiveDateTime, Utc};

use authr_core::store::{FieldSchema, FieldType};
use serde_json::Value;

use crate::{
    auth::types::AdditionalFields,
    common::{DatabaseOperationsError, SqlxPool},
};

/// SQL flavour of the connected backend.
///
/// It decides how identifiers are quoted and how bind placeholders are
/// written. Everything else about statement construction is shared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    #[cfg(feature = "mysql")]
    Mysql,
    #[cfg(feature = "postgres")]
    Postgres,
    #[cfg(feature = "sqlite")]
    Sqlite,
}

impl Dialect {
    pub fn of(pool: &SqlxPool) -> Self {
        match pool {
            #[cfg(feature = "mysql")]
            SqlxPool::Mysql(_) => Self::Mysql,
            #[cfg(feature = "postgres")]
            SqlxPool::Postgres(_) => Self::Postgres,
            #[cfg(feature = "sqlite")]
            SqlxPool::Sqlite(_) => Self::Sqlite,
        }
    }

    /// Character used to quote identifiers.
    ///
    /// MySQL only accepts double quotes for identifiers under `ANSI_QUOTES`,
    /// so it uses backticks.
    pub fn quote(self) -> char {
        match self {
            #[cfg(feature = "mysql")]
            Self::Mysql => '`',
            #[cfg(feature = "postgres")]
            Self::Postgres => '"',
            #[cfg(feature = "sqlite")]
            Self::Sqlite => '"',
        }
    }

    /// Placeholder for the bind parameter at the 1-based `index`.
    pub fn placeholder(self, index: usize) -> String {
        match self {
            #[cfg(feature = "mysql")]
            Self::Mysql => "?".to_owned(),
            #[cfg(feature = "postgres")]
            Self::Postgres => format!("${index}"),
            #[cfg(feature = "sqlite")]
            Self::Sqlite => {
                let _ = index;
                "?".to_owned()
            }
        }
    }

    /// Quotes an identifier, doubling any embedded quote character.
    pub fn quote_identifier(self, identifier: &str) -> String {
        let quote = self.quote();
        let mut quoted = String::with_capacity(identifier.len() + 2);
        quoted.push(quote);
        for character in identifier.chars() {
            if character == quote {
                quoted.push(quote);
            }
            quoted.push(character);
        }
        quoted.push(quote);
        quoted
    }
}

// -------------------- Bind Values --------------------

/// A value ready to be bound, already converted to its storage type.
///
/// Every variant carries an `Option` so a `NULL` keeps the type of the column
/// it is written to.
#[derive(Clone)]
pub enum SqlValue {
    Text(Option<String>),
    Integer(Option<i64>),
    Float(Option<f64>),
    Flag(Option<i16>),
    Timestamp(Option<NaiveDateTime>),
    Binary(Option<Vec<u8>>),
}

impl SqlValue {
    pub fn text(value: impl Into<String>) -> Self {
        Self::Text(Some(value.into()))
    }

    pub fn flag(value: bool) -> Self {
        Self::Flag(Some(i16::from(value)))
    }

    pub fn timestamp(value: DateTime<Utc>) -> Self {
        Self::Timestamp(Some(value.naive_utc()))
    }

    pub fn optional_timestamp(value: Option<DateTime<Utc>>) -> Self {
        Self::Timestamp(value.map(|value| value.naive_utc()))
    }

    /// A `NULL` typed after the field it is written to.
    pub fn null(field_type: FieldType) -> Self {
        match field_type {
            FieldType::String | FieldType::Json => Self::Text(None),
            FieldType::Integer => Self::Integer(None),
            FieldType::Float => Self::Float(None),
            FieldType::Boolean => Self::Flag(None),
            FieldType::DateTime => Self::Timestamp(None),
            FieldType::Bytes => Self::Binary(None),
        }
    }
}

// -------------------- Statement Builder --------------------

/// SQL text plus its ordered bind values.
///
/// Identifiers are always quoted for the active dialect and values are always
/// bound; nothing user-provided is interpolated into the SQL text.
pub struct Statement {
    pub dialect: Dialect,
    pub sql: String,
    pub binds: Vec<SqlValue>,
}

impl Statement {
    fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            sql: String::new(),
            binds: Vec::new(),
        }
    }

    /// Appends fixed SQL text written in this file.
    pub fn sql(&mut self, fragment: &str) -> &mut Self {
        self.sql.push_str(fragment);
        self
    }

    /// Appends a quoted identifier.
    pub fn ident(&mut self, identifier: &str) -> &mut Self {
        let quoted = self.dialect.quote_identifier(identifier);
        self.sql.push_str(&quoted);
        self
    }

    /// Appends a placeholder and records its value.
    pub fn bind(&mut self, value: SqlValue) -> &mut Self {
        self.binds.push(value);
        let placeholder = self.dialect.placeholder(self.binds.len());
        self.sql.push_str(&placeholder);
        self
    }

    /// Appends `WHERE column <op> ? [AND column <op> ?]...`.
    ///
    /// Operators are fixed literals supplied by this file.
    pub fn filter(&mut self, conditions: Vec<(&str, &'static str, SqlValue)>) -> &mut Self {
        for (index, (column, operator, value)) in conditions.into_iter().enumerate() {
            self.sql(if index == 0 { " WHERE " } else { " AND " });
            self.ident(column);
            self.sql(" ");
            self.sql(operator);
            self.sql(" ");
            self.bind(value);
        }
        self
    }
}

/// `SELECT <built-in + returned additional columns> FROM <table>`.
pub fn select_stmt(
    dialect: Dialect,
    table: &str,
    builtin: &[&FieldSchema],
    additional: &[FieldSchema],
) -> Statement {
    let mut stmt = Statement::new(dialect);
    stmt.sql("SELECT ");

    let columns = builtin
        .iter()
        .copied()
        .chain(additional.iter().filter(|field| field.is_returned()));

    for (index, field) in columns.enumerate() {
        if index > 0 {
            stmt.sql(", ");
        }
        stmt.ident(field.column());
    }

    stmt.sql(" FROM ").ident(table);
    stmt
}

/// `INSERT INTO <table> (<columns>) VALUES (<binds>)`.
pub fn insert_stmt(dialect: Dialect, table: &str, values: Vec<(&str, SqlValue)>) -> Statement {
    let mut stmt = Statement::new(dialect);
    stmt.sql("INSERT INTO ").ident(table).sql(" (");

    for (index, (column, _)) in values.iter().enumerate() {
        if index > 0 {
            stmt.sql(", ");
        }
        stmt.ident(column);
    }

    stmt.sql(") VALUES (");

    for (index, (_, value)) in values.into_iter().enumerate() {
        if index > 0 {
            stmt.sql(", ");
        }
        stmt.bind(value);
    }

    stmt.sql(")");
    stmt
}

/// `UPDATE <table> SET <column> = ?, ... WHERE <key column> = ?`.
pub fn update_stmt(
    dialect: Dialect,
    table: &str,
    sets: Vec<(&str, SqlValue)>,
    key_column: &str,
    key: String,
) -> Statement {
    let mut stmt = Statement::new(dialect);
    stmt.sql("UPDATE ").ident(table).sql(" SET ");

    for (index, (column, value)) in sets.into_iter().enumerate() {
        if index > 0 {
            stmt.sql(", ");
        }
        stmt.ident(column).sql(" = ").bind(value);
    }

    stmt.filter(vec![(key_column, "=", SqlValue::text(key))]);
    stmt
}

/// `DELETE FROM <table> WHERE ...`.
pub fn delete_stmt(
    dialect: Dialect,
    table: &str,
    conditions: Vec<(&str, &'static str, SqlValue)>,
) -> Statement {
    let mut stmt = Statement::new(dialect);
    stmt.sql("DELETE FROM ").ident(table).filter(conditions);
    stmt
}

// -------------------- Additional Fields --------------------

pub fn invalid_field(field: &FieldSchema, reason: &str) -> DatabaseOperationsError {
    DatabaseOperationsError::InvalidData(format!("additional field '{}' {reason}", field.name()))
}

/// Rejects supplied fields that are not registered or do not accept input.
pub fn validate_supplied(
    registered: &[FieldSchema],
    supplied: &AdditionalFields,
) -> Result<(), DatabaseOperationsError> {
    for name in supplied.keys() {
        let Some(field) = registered.iter().find(|field| field.name() == name) else {
            return Err(DatabaseOperationsError::InvalidData(format!(
                "unknown additional field '{name}'"
            )));
        };

        if !field.is_input() {
            return Err(invalid_field(field, "does not accept input"));
        }
    }

    Ok(())
}

/// Validates a JSON value against the field's [`FieldType`] and converts it
/// to its storage representation.
pub fn field_value(
    field: &FieldSchema,
    value: &Value,
) -> Result<SqlValue, DatabaseOperationsError> {
    if value.is_null() {
        if field.is_required() {
            return Err(invalid_field(field, "is required and cannot be null"));
        }
        return Ok(SqlValue::null(field.field_type()));
    }

    Ok(match field.field_type() {
        FieldType::String => SqlValue::text(
            value
                .as_str()
                .ok_or_else(|| invalid_field(field, "must be a string"))?,
        ),
        FieldType::Integer => SqlValue::Integer(Some(
            value
                .as_i64()
                .ok_or_else(|| invalid_field(field, "must be a 64-bit integer"))?,
        )),
        FieldType::Float => SqlValue::Float(Some(
            value
                .as_f64()
                .ok_or_else(|| invalid_field(field, "must be a number"))?,
        )),
        FieldType::Boolean => SqlValue::flag(
            value
                .as_bool()
                .ok_or_else(|| invalid_field(field, "must be a boolean"))?,
        ),
        FieldType::DateTime => {
            let text = value
                .as_str()
                .ok_or_else(|| invalid_field(field, "must be an RFC 3339 string"))?;
            let parsed = DateTime::parse_from_rfc3339(text)
                .map_err(|_| invalid_field(field, "must be a valid RFC 3339 date-time"))?;
            SqlValue::timestamp(parsed.with_timezone(&Utc))
        }
        FieldType::Json => SqlValue::text(
            serde_json::to_string(value)
                .map_err(|_| invalid_field(field, "must be serializable JSON"))?,
        ),
        FieldType::Bytes => {
            let items = value
                .as_array()
                .ok_or_else(|| invalid_field(field, "must be an array of bytes"))?;
            let bytes = items
                .iter()
                .map(|item| item.as_u64().and_then(|number| u8::try_from(number).ok()))
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(|| invalid_field(field, "must contain integers from 0 to 255"))?;
            SqlValue::Binary(Some(bytes))
        }
    })
}

/// Resolves the additional columns written by an INSERT.
///
/// Supplied values win over defaults. Fields with neither are omitted so the
/// database applies its own default, unless the field is required.
pub fn insert_additional<'a>(
    registered: &'a [FieldSchema],
    supplied: &AdditionalFields,
) -> Result<Vec<(&'a str, SqlValue)>, DatabaseOperationsError> {
    validate_supplied(registered, supplied)?;

    let mut values = Vec::new();

    for field in registered {
        match supplied.get(field.name()).or_else(|| field.default_value()) {
            Some(value) => values.push((field.column(), field_value(field, value)?)),
            None if field.is_required() => return Err(invalid_field(field, "is required")),
            None => {}
        }
    }

    Ok(values)
}

/// Resolves the additional columns written by an UPDATE.
///
/// Only explicitly supplied fields are written; defaults are never applied
/// and omitted fields are left untouched.
pub fn update_additional<'a>(
    registered: &'a [FieldSchema],
    supplied: &AdditionalFields,
) -> Result<Vec<(&'a str, SqlValue)>, DatabaseOperationsError> {
    validate_supplied(registered, supplied)?;

    let mut values = Vec::new();

    for field in registered {
        if let Some(value) = supplied.get(field.name()) {
            values.push((field.column(), field_value(field, value)?));
        }
    }

    Ok(values)
}
