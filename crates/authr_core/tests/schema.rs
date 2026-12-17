use authr_core::store::{AuthrDatabaseSchema, EntitySchema, FieldSchema, FieldType, SchemaError};

fn field(name: &str, column: &str) -> FieldSchema {
    FieldSchema::new(name, column, FieldType::String)
}

fn user() -> EntitySchema {
    EntitySchema::new("user", "user")
        .with_field(field("id", "id"))
        .unwrap()
        .with_field(field("email_verified", "emailVerified"))
        .unwrap()
}

mod entities {
    use super::*;

    #[test]
    fn registers_and_finds() {
        let mut schema = AuthrDatabaseSchema::new();
        schema.register_entity(user()).unwrap();

        let entity = schema.entity("user").unwrap();
        assert_eq!(entity.table(), "user");
        assert_eq!(entity.column("email_verified"), Some("emailVerified"));
        assert!(schema.entity("missing").is_none());
    }

    #[test]
    fn rejects_duplicate_without_overwriting() {
        let mut schema = AuthrDatabaseSchema::new();
        schema.register_entity(user()).unwrap();

        let replacement = EntitySchema::new("user", "other_table");

        assert_eq!(
            schema.register_entity(replacement),
            Err(SchemaError::EntityAlreadyExists("user".into()))
        );

        assert_eq!(schema.entity("user").unwrap().table(), "user");
        assert_eq!(schema.entities().len(), 1);
    }

    #[test]
    fn rejects_table_conflict() {
        let mut schema = AuthrDatabaseSchema::new();
        schema.register_entity(user()).unwrap();

        assert_eq!(
            schema.register_entity(EntitySchema::new("profile", "user")),
            Err(SchemaError::TableConflict {
                table: "user".into(),
                existing_entity: "user".into(),
            })
        );

        assert!(schema.entity("profile").is_none());
    }

    #[test]
    fn same_column_is_allowed_in_different_entities() {
        let mut schema = AuthrDatabaseSchema::new();
        schema.register_entity(user()).unwrap();

        let session = EntitySchema::new("session", "session")
            .with_field(field("id", "id"))
            .unwrap();

        schema.register_entity(session).unwrap();
    }

    #[test]
    fn plugins_can_extend_existing_and_register_new() {
        let mut schema = AuthrDatabaseSchema::new();
        schema.register_entity(user()).unwrap();

        schema
            .require_entity_mut("user")
            .unwrap()
            .add_field(field("bio", "bio"))
            .unwrap();

        let profile = EntitySchema::new("profile", "profile")
            .with_field(field("id", "id"))
            .unwrap();

        schema.register_entity(profile).unwrap();

        let user = schema.entity("user").unwrap();
        assert_eq!(user.column("bio"), Some("bio"));

        // Earlier fields are untouched.
        assert_eq!(user.column("id"), Some("id"));
        assert!(schema.entity("profile").is_some());
    }

    #[test]
    fn missing_is_an_error() {
        let mut schema = AuthrDatabaseSchema::new();

        assert_eq!(
            schema.require_entity_mut("user").err(),
            Some(SchemaError::EntityNotFound("user".into()))
        );

        assert_eq!(
            schema.require_entity("user").err(),
            Some(SchemaError::EntityNotFound("user".into()))
        );
    }
}

mod fields {
    use super::*;

    #[test]
    fn rejects_duplicate_and_column_conflict() {
        let mut entity = user();

        assert_eq!(
            entity.add_field(field("id", "other")),
            Err(SchemaError::FieldAlreadyExists {
                entity: "user".into(),
                field: "id".into(),
            })
        );

        assert_eq!(
            entity.add_field(field("verified", "emailVerified")),
            Err(SchemaError::ColumnConflict {
                entity: "user".into(),
                column: "emailVerified".into(),
                existing_field: "email_verified".into(),
            })
        );

        assert_eq!(entity.fields().len(), 2);
    }
}
