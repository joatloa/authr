use authr_core::{
    AuthrPool,
    pool::{AuthrDatabaseSchema, EntitySchema, FieldSchema, FieldType, SchemaError},
};

use crate::common::DatabaseOperationsError;

pub const USER: &str = "user";
pub const SESSION: &str = "session";
pub const ACCOUNT: &str = "account";
pub const VERIFICATION: &str = "verification";

// -------------------- Registration --------------------

/// Registers the `user`, `session`, `account` and `verification` entities.
pub fn register_auth_schema(schema: &mut AuthrDatabaseSchema) -> Result<(), SchemaError> {
    schema.register_entities([
        entity(
            USER,
            &[
                ("id", "id", FieldType::String),
                ("name", "name", FieldType::String),
                ("email", "email", FieldType::String),
                ("email_verified", "emailVerified", FieldType::Boolean),
                ("image", "image", FieldType::String),
                ("created_at", "createdAt", FieldType::DateTime),
                ("updated_at", "updatedAt", FieldType::DateTime),
            ],
        )?,
        entity(
            SESSION,
            &[
                ("id", "id", FieldType::String),
                ("user_id", "userId", FieldType::String),
                ("token_hash", "tokenHash", FieldType::String),
                ("expires_at", "expiresAt", FieldType::DateTime),
                ("ip_address", "ipAddress", FieldType::String),
                ("user_agent", "userAgent", FieldType::String),
                ("created_at", "createdAt", FieldType::DateTime),
                ("updated_at", "updatedAt", FieldType::DateTime),
            ],
        )?,
        entity(
            ACCOUNT,
            &[
                ("id", "id", FieldType::String),
                ("user_id", "userId", FieldType::String),
                ("account_id", "accountId", FieldType::String),
                ("provider_id", "providerId", FieldType::String),
                ("access_token", "accessToken", FieldType::String),
                ("refresh_token", "refreshToken", FieldType::String),
                (
                    "access_token_expires_at",
                    "accessTokenExpiresAt",
                    FieldType::DateTime,
                ),
                (
                    "refresh_token_expires_at",
                    "refreshTokenExpiresAt",
                    FieldType::DateTime,
                ),
                ("scope", "scope", FieldType::String),
                ("id_token", "idToken", FieldType::String),
                ("password_hash", "passwordHash", FieldType::String),
                ("created_at", "createdAt", FieldType::DateTime),
                ("updated_at", "updatedAt", FieldType::DateTime),
            ],
        )?,
        entity(
            VERIFICATION,
            &[
                ("id", "id", FieldType::String),
                ("identifier", "identifier", FieldType::String),
                ("value", "value", FieldType::String),
                ("expires_at", "expiresAt", FieldType::DateTime),
                ("created_at", "createdAt", FieldType::DateTime),
                ("updated_at", "updatedAt", FieldType::DateTime),
            ],
        )?,
    ])
}

/// Builds an entity whose table has the same name as the entity.
fn entity(name: &str, fields: &[(&str, &str, FieldType)]) -> Result<EntitySchema, SchemaError> {
    let mut entity = EntitySchema::new(name, name);

    for (field, column, field_type) in fields {
        entity.add_field(FieldSchema::new(*field, *column, *field_type))?;
    }

    Ok(entity)
}

// -------------------- Resolved Columns --------------------

/// Resolves the field definitions an auth entity relies on.
macro_rules! columns {
    ($name:ident, $entity:expr, [$($field:ident),+ $(,)?]) => {
        #[derive(Clone, Debug, PartialEq)]
        pub(crate) struct $name {
            /// Database table used by this entity.
            pub(crate) table: String,

            /// Core auth fields.
            $(pub(crate) $field: FieldSchema,)+

            /// Additional fields contributed by other plugins.
            pub(crate) additional_fields: Vec<FieldSchema>,
        }

        impl $name {
            fn resolve(
                schema: &AuthrDatabaseSchema,
            ) -> Result<Self, DatabaseOperationsError> {
                let entity = schema.require_entity($entity)?;

                let additional_fields = entity
                    .fields()
                    .iter()
                    .filter(|field| {
                        ![$(stringify!($field)),+].contains(&field.name())
                    })
                    .cloned()
                    .collect();

                Ok(Self {
                    table: entity.table().to_owned(),
                    $(
                        $field: entity
                            .field(stringify!($field))
                            .ok_or_else(|| SchemaError::FieldNotFound {
                                entity: entity.name().to_owned(),
                                field: stringify!($field).to_owned(),
                            })?
                            .clone(),
                    )+
                    additional_fields,
                })
            }
        }
    };
}

columns!(
    UserColumns,
    USER,
    [
        id,
        name,
        email,
        email_verified,
        image,
        created_at,
        updated_at
    ]
);

columns!(
    SessionColumns,
    SESSION,
    [
        id, user_id, token_hash, expires_at, ip_address, user_agent, created_at, updated_at
    ]
);

columns!(
    AccountColumns,
    ACCOUNT,
    [
        id,
        user_id,
        account_id,
        provider_id,
        access_token,
        refresh_token,
        access_token_expires_at,
        refresh_token_expires_at,
        scope,
        id_token,
        password_hash,
        created_at,
        updated_at
    ]
);

columns!(
    VerificationColumns,
    VERIFICATION,
    [id, identifier, value, expires_at, created_at, updated_at]
);

// -------------------- Resolved Schema --------------------

/// Owned snapshot of the auth entities used by database operations.
///
/// Cloning the entities releases the shared schema lock before database
/// operations begin. Each entity retains all registered field definitions,
/// including fields contributed by other plugins.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AuthColumns {
    pub(crate) user: UserColumns,
    pub(crate) session: SessionColumns,
    pub(crate) account: AccountColumns,
    pub(crate) verification: VerificationColumns,
}

impl AuthColumns {
    /// Resolves the auth entities from the database's shared schema registry.
    pub(crate) fn load<P>(database: &AuthrPool<P>) -> Result<Self, DatabaseOperationsError>
    where
        P: Send + Sync + 'static,
    {
        Self::resolve(&database.schema())
    }

    pub(crate) fn resolve(schema: &AuthrDatabaseSchema) -> Result<Self, DatabaseOperationsError> {
        Ok(Self {
            user: UserColumns::resolve(schema)?,
            session: SessionColumns::resolve(schema)?,
            account: AccountColumns::resolve(schema)?,
            verification: VerificationColumns::resolve(schema)?,
        })
    }
}

impl From<SchemaError> for DatabaseOperationsError {
    fn from(error: SchemaError) -> Self {
        Self::InvalidSchema(error.to_string())
    }
}
