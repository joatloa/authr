use super::{FieldSchema, SchemaError};

/// A logical entity and the database table it maps to.
///
/// The logical name is what Authr and plugins use in code; the table name
/// is what is used in SQL.
///
/// Fields can only be added through [`add_field`](Self::add_field) or
/// [`with_field`](Self::with_field), which keep logical names and database
/// columns unique within the entity.
#[derive(Clone, Debug, PartialEq)]
pub struct EntitySchema {
    name: String,
    table: String,
    fields: Vec<FieldSchema>,
}

impl EntitySchema {
    // ----- Construction

    /// Creates an entity with a logical name and its database table name.
    pub fn new(name: impl Into<String>, table: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            fields: Vec::new(),
        }
    }

    // ----- Builder

    /// Builder-style version of [`add_field`](Self::add_field).
    ///
    /// Returns an error if the field's logical name or database column
    /// conflicts with an existing field.
    pub fn with_field(mut self, field: FieldSchema) -> Result<Self, SchemaError> {
        self.add_field(field)?;
        Ok(self)
    }

    /// Adds a field to the entity.
    ///
    /// Fails without modifying the entity if another field already uses
    /// the same logical name or database column.
    pub fn add_field(&mut self, field: FieldSchema) -> Result<(), SchemaError> {
        if self.has_field(field.name()) {
            return Err(SchemaError::FieldAlreadyExists {
                entity: self.name.clone(),
                field: field.name().to_owned(),
            });
        }

        if let Some(existing) = self.fields.iter().find(|f| f.column() == field.column()) {
            return Err(SchemaError::ColumnConflict {
                entity: self.name.clone(),
                column: field.column().to_owned(),
                existing_field: existing.name().to_owned(),
            });
        }

        self.fields.push(field);
        Ok(())
    }

    // ----- Accessors

    /// Returns the logical entity name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the actual database table name.
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Returns the entity's fields in registration order.
    pub fn fields(&self) -> &[FieldSchema] {
        &self.fields
    }

    /// Looks up a field by its logical name.
    ///
    /// Returns `None` when the field does not exist.
    pub fn field(&self, name: &str) -> Option<&FieldSchema> {
        self.fields.iter().find(|field| field.name() == name)
    }

    /// Returns the database column mapped to a logical field name.
    ///
    /// Returns `None` when the logical field does not exist.
    pub fn column(&self, name: &str) -> Option<&str> {
        self.field(name).map(FieldSchema::column)
    }

    /// Returns whether a field with the given logical name exists.
    pub fn has_field(&self, name: &str) -> bool {
        self.field(name).is_some()
    }
}
