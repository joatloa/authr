use authr_core::database::AuthDatabaseError;

/// Converts a redb error into the database error exposed by Authr.
pub(crate) fn map_redb_error(error: impl std::fmt::Display) -> AuthDatabaseError {
    AuthDatabaseError::Query(error.to_string())
}
