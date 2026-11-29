use diesel::result::Error as DieselError;

use authr_core::database::AuthDatabaseError;

/// Converts a Diesel error into the database error exposed by Authr Core.
pub(crate) fn map_diesel_error(error: DieselError) -> AuthDatabaseError {
    match error {
        DieselError::NotFound => AuthDatabaseError::NotFound,

        DieselError::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _) => {
            AuthDatabaseError::Conflict
        }

        DieselError::DatabaseError(diesel::result::DatabaseErrorKind::ForeignKeyViolation, _) => {
            AuthDatabaseError::ConstraintViolation
        }

        error => AuthDatabaseError::Query(error.to_string()),
    }
}
