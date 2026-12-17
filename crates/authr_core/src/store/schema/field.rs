use serde_json::Value;

/// Describes how Authr interprets and serializes a field's value.
///
/// This represents the application-level type, not the physical database
/// column type. Plugins remain responsible for defining their database
/// schema and migrations.
///
/// Database adapters convert between the physical column representation
/// and the corresponding application value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// UTF-8 text.
    String,
    /// Signed integral number.
    Integer,
    /// Floating-point number.
    Float,
    /// Boolean value.
    Boolean,
    /// Date and time value.
    DateTime,
    /// Structured JSON value.
    Json,
    /// Raw byte sequence.
    Bytes,
}

/// A logical field and the database column it maps to.
///
/// The logical name is what Authr and plugins use in code; the column name
/// is what is used in SQL. The two are independent.
///
/// The field type describes the application's expected value representation,
/// independently of the physical database column type.
///
/// Application properties describe how Authr handles the field:
/// whether it is required, has an application default, accepts client input
/// and is included in responses.
///
/// # Examples
///
/// ```
/// use authr_core::store::{FieldSchema, FieldType};
///
/// let field = FieldSchema::new("bio", "biography", FieldType::String)
///     .with_required(false)
///     .with_input(true)
///     .with_returned(true);
///
/// assert_eq!(field.name(), "bio");
/// assert_eq!(field.column(), "biography");
/// assert_eq!(field.field_type(), FieldType::String);
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct FieldSchema {
    name: String,
    column: String,
    field_type: FieldType,

    // ----- Application properties
    required: bool,
    default_value: Option<Value>,
    input: bool,
    returned: bool,
}

impl FieldSchema {
    // ----- Construction

    /// Creates a field with the specified application-level type.
    ///
    /// Fields are required by default, accepted as input and returned in
    /// application responses.
    pub fn new(name: impl Into<String>, column: impl Into<String>, field_type: FieldType) -> Self {
        Self {
            name: name.into(),
            column: column.into(),
            field_type,

            required: true,
            default_value: None,
            input: true,
            returned: true,
        }
    }

    // ----- Builder

    /// Sets whether the application requires a value for this field.
    ///
    /// This is independent of database nullability. A field can be nullable
    /// in the database but still required by an application operation.
    #[must_use]
    pub fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    /// Sets the default applied by the application.
    ///
    /// This is the application-level fallback value, not a database column
    /// default. Passing a value that is not assignable to the field's
    /// [`FieldType`] is not checked here; consumers interpreting the schema
    /// are responsible for compatible values.
    #[must_use]
    pub fn with_default_value(mut self, value: impl Into<Value>) -> Self {
        self.default_value = Some(value.into());
        self
    }

    /// Sets whether clients may supply this field as input.
    #[must_use]
    pub fn with_input(mut self, input: bool) -> Self {
        self.input = input;
        self
    }

    /// Sets whether this field is included in application responses.
    #[must_use]
    pub fn with_returned(mut self, returned: bool) -> Self {
        self.returned = returned;
        self
    }

    // ----- Accessors

    /// Returns the logical field name used by Authr.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the actual database column name.
    pub fn column(&self) -> &str {
        &self.column
    }

    /// Returns the application's expected value type.
    pub fn field_type(&self) -> FieldType {
        self.field_type
    }

    /// Returns whether the application requires a value for this field.
    pub fn is_required(&self) -> bool {
        self.required
    }

    /// Returns the application default, if one is configured.
    ///
    /// `None` means the application defines no default; it is independent of
    /// whether the field is [required](Self::is_required).
    pub fn default_value(&self) -> Option<&Value> {
        self.default_value.as_ref()
    }

    /// Returns whether clients may supply this field as input.
    pub fn is_input(&self) -> bool {
        self.input
    }

    /// Returns whether this field is included in application responses.
    pub fn is_returned(&self) -> bool {
        self.returned
    }
}
