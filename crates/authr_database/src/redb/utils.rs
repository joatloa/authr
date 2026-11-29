use redb::{ReadableTable, Table};
use serde::{Serialize, de::DeserializeOwned};

use authr_core::database::{AuthDatabaseError, AuthDatabaseResult};

use crate::redb::error::map_redb_error;

// -------------------- Serialization --------------------

/// Serializes a value into JSON bytes.
pub(crate) fn encode<T: Serialize>(value: &T) -> AuthDatabaseResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|error| AuthDatabaseError::InvalidData(error.to_string()))
}

/// Deserializes a value from JSON bytes.
pub(crate) fn decode<T: DeserializeOwned>(value: &[u8]) -> AuthDatabaseResult<T> {
    serde_json::from_slice(value).map_err(|error| AuthDatabaseError::InvalidData(error.to_string()))
}

// -------------------- Table Operations --------------------

/// Finds an entry by its primary key.
pub(crate) fn get<T: DeserializeOwned>(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    id: &str,
) -> AuthDatabaseResult<Option<T>> {
    table
        .get(id)
        .map_err(map_redb_error)?
        .map(|value| decode(value.value()))
        .transpose()
}

/// Inserts a new value into a table.
///
/// Returns a conflict if the primary key already exists.
pub(crate) fn insert<T: Serialize>(
    table: &mut Table<'_, &str, &[u8]>,
    id: &str,
    value: &T,
) -> AuthDatabaseResult<()> {
    if table.get(id).map_err(map_redb_error)?.is_some() {
        return Err(AuthDatabaseError::Conflict);
    }

    let bytes = encode(value)?;

    table.insert(id, bytes.as_slice()).map_err(map_redb_error)?;

    Ok(())
}

/// Replaces an existing value in a table.
///
/// Returns `false` if the primary key does not exist.
pub(crate) fn replace<T: Serialize>(
    table: &mut Table<'_, &str, &[u8]>,
    id: &str,
    value: &T,
) -> AuthDatabaseResult<bool> {
    if table.get(id).map_err(map_redb_error)?.is_none() {
        return Ok(false);
    }

    let bytes = encode(value)?;

    table.insert(id, bytes.as_slice()).map_err(map_redb_error)?;

    Ok(true)
}

/// Removes an entry by its primary key.
pub(crate) fn remove(table: &mut Table<'_, &str, &[u8]>, id: &str) -> AuthDatabaseResult<bool> {
    Ok(table.remove(id).map_err(map_redb_error)?.is_some())
}

// -------------------- Index Helpers --------------------
pub fn get_ids(
    table: &impl redb::ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> AuthDatabaseResult<Vec<String>> {
    Ok(get::<Vec<String>>(table, key)?.unwrap_or_default())
}

fn set_ids(
    table: &mut Table<'_, &str, &[u8]>,
    key: &str,
    ids: &[String],
) -> AuthDatabaseResult<()> {
    if ids.is_empty() {
        remove(table, key)?;
    } else if get::<Vec<String>>(table, key)?.is_some() {
        replace(table, key, &ids.to_vec())?;
    } else {
        insert(table, key, &ids.to_vec())?;
    }

    Ok(())
}

pub fn add_id(table: &mut Table<'_, &str, &[u8]>, key: &str, id: &str) -> AuthDatabaseResult<()> {
    let mut ids = get_ids(table, key)?;

    if !ids.iter().any(|existing| existing == id) {
        ids.push(id.to_string());
        set_ids(table, key, &ids)?;
    }

    Ok(())
}

pub fn remove_id(
    table: &mut Table<'_, &str, &[u8]>,
    key: &str,
    id: &str,
) -> AuthDatabaseResult<()> {
    let mut ids = get_ids(table, key)?;
    ids.retain(|existing| existing != id);
    set_ids(table, key, &ids)
}

pub fn provider_account_key(provider_id: &str, account_id: &str) -> String {
    format!("{}:{provider_id}{account_id}", provider_id.len())
}
