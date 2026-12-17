//! Logical database schema definitions shared across Authr plugins.
//!
//! [`AuthrDatabaseSchema`] is the registry of [`EntitySchema`] values built
//! during schema registration. Each entity maps a logical name to a database
//! table and contains [`FieldType`]-annotated [`FieldSchema`] values mapping
//! logical field names to columns. Uniqueness is enforced for entity names,
//! table names, logical field names within an entity, and column names within
//! an entity.
//!
//! The model is storage-agnostic metadata. It does not generate SQL or run
//! migrations; those remain owned by plugins and their database implementations.

mod entity;
mod error;
mod field;

pub use entity::EntitySchema;
pub use error::SchemaError;
pub use field::{FieldSchema, FieldType};

/// Shared, extensible description of Authr's logical database structure.
///
/// The schema is independent of any database driver. It records which
/// entities exist, which table each one lives in, and which column and type
/// back each logical field.
///
/// Plugins contribute to one shared [`AuthrDatabaseSchema`] during the schema
/// registration phase of [`Authr::build`](crate::Authr::build).
///
/// The registry does not create or migrate tables. Migrations remain owned
/// by the plugins.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuthrDatabaseSchema {
    entities: Vec<EntitySchema>,
}

impl AuthrDatabaseSchema {
    // ----- Construction

    /// Creates an empty schema registry.
    pub fn new() -> Self {
        Self::default()
    }

    // ----- Builder

    /// Registers a new entity.
    ///
    /// Fails without modifying the registry if the logical entity name or
    /// database table is already registered.
    pub fn register_entity(&mut self, entity: EntitySchema) -> Result<(), SchemaError> {
        if self.entity(entity.name()).is_some() {
            return Err(SchemaError::EntityAlreadyExists(entity.name().to_owned()));
        }

        if let Some(existing) = self.entities.iter().find(|e| e.table() == entity.table()) {
            return Err(SchemaError::TableConflict {
                table: entity.table().to_owned(),
                existing_entity: existing.name().to_owned(),
            });
        }

        self.entities.push(entity);
        Ok(())
    }

    /// Registers multiple entities atomically.
    ///
    /// Each entity is checked using the same rules as
    /// [`register_entity`](Self::register_entity).
    ///
    /// If any entity fails registration, the registry remains unchanged.
    /// This is useful when a plugin contributes several related entities
    /// that should either all be registered or none.
    pub fn register_entities<I>(&mut self, entities: I) -> Result<(), SchemaError>
    where
        I: IntoIterator<Item = EntitySchema>,
    {
        let mut candidate = self.clone();

        entities
            .into_iter()
            .try_for_each(|entity| candidate.register_entity(entity))?;

        *self = candidate;
        Ok(())
    }

    // ----- Accessors

    /// Looks up an entity by its logical name.
    ///
    /// Returns `None` when the entity is not registered.
    pub fn entity(&self, name: &str) -> Option<&EntitySchema> {
        self.entities.iter().find(|entity| entity.name() == name)
    }

    /// Looks up an entity mutably by its logical name.
    ///
    /// Returns `None` when the entity is not registered.
    pub fn entity_mut(&mut self, name: &str) -> Option<&mut EntitySchema> {
        self.entities
            .iter_mut()
            .find(|entity| entity.name() == name)
    }

    /// Looks up an entity by its logical name.
    ///
    /// Returns [`SchemaError::EntityNotFound`] when the entity is missing.
    pub fn require_entity(&self, name: &str) -> Result<&EntitySchema, SchemaError> {
        self.entity(name)
            .ok_or_else(|| SchemaError::EntityNotFound(name.to_owned()))
    }

    /// Looks up an entity mutably by its logical name.
    ///
    /// Returns [`SchemaError::EntityNotFound`] when the entity is missing.
    pub fn require_entity_mut(&mut self, name: &str) -> Result<&mut EntitySchema, SchemaError> {
        self.entity_mut(name)
            .ok_or_else(|| SchemaError::EntityNotFound(name.to_owned()))
    }

    /// Returns all registered entities in registration order.
    pub fn entities(&self) -> &[EntitySchema] {
        &self.entities
    }
}
