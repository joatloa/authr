use thiserror::Error;

/// Errors returned while building or extending the shared database schema.
///
/// These errors are returned by [`EntitySchema`](super::EntitySchema) and
/// [`AuthrDatabaseSchema`](super::AuthrDatabaseSchema) when a schema
/// registration or lookup fails.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SchemaError {
    /// An entity with the same logical name is already registered.
    #[error("entity '{0}' is already registered")]
    EntityAlreadyExists(String),

    /// Another entity already maps to the same database table.
    #[error("table '{table}' is already used by entity '{existing_entity}'")]
    TableConflict {
        table: String,
        existing_entity: String,
    },

    /// The requested entity is not registered.
    #[error("entity '{0}' is not registered")]
    EntityNotFound(String),

    /// The entity already has a field with the same logical name.
    #[error("entity '{entity}' already has a field named '{field}'")]
    FieldAlreadyExists { entity: String, field: String },

    /// The entity already maps another field to the same database column.
    #[error("entity '{entity}' already maps column '{column}' to field '{existing_field}'")]
    ColumnConflict {
        entity: String,
        column: String,
        existing_field: String,
    },

    /// The requested field does not exist on the entity.
    #[error("entity '{entity}' has no field named '{field}'")]
    FieldNotFound { entity: String, field: String },
}
