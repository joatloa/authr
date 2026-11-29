mod common;

use chrono::{Duration, Utc};

use authr_core::database::{VerificationDeleteFilter, VerificationLookup};

use common::{backends::create_database, fixtures};

// -------------------- Create Verification --------------------

#[tokio::test]
async fn create_verification() {
    let database = create_database().await.unwrap();
    let verification = fixtures::verification();

    let created = database
        .create_verification(verification.clone())
        .await
        .unwrap();

    assert_eq!(created.id, verification.id);
    assert_eq!(created.identifier, verification.identifier);
    assert_eq!(created.value, verification.value);
    assert_eq!(created.expires_at, verification.expires_at);
}

// -------------------- Find Verification --------------------

#[tokio::test]
async fn find_verification_by_id() {
    let database = create_database().await.unwrap();
    let verification = database
        .create_verification(fixtures::verification())
        .await
        .unwrap();

    let id = verification.id.to_string();

    let found = database
        .find_verification(VerificationLookup::Id(&id))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.id, verification.id);
    assert_eq!(found.identifier, verification.identifier);
    assert_eq!(found.value, verification.value);
}

#[tokio::test]
async fn find_missing_verification_returns_none() {
    let database = create_database().await.unwrap();
    let id = uuid::Uuid::new_v4().to_string();

    let found = database
        .find_verification(VerificationLookup::Id(&id))
        .await
        .unwrap();

    assert!(found.is_none());
}

// -------------------- Update Verification --------------------

#[tokio::test]
async fn update_verification() {
    let database = create_database().await.unwrap();
    let mut verification = database
        .create_verification(fixtures::verification())
        .await
        .unwrap();

    verification.identifier = "updated@example.com".to_string();
    verification.value = "updated-value".to_string();
    verification.expires_at = Utc::now() + Duration::days(1);

    let updated = database
        .update_verification(verification.clone())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(updated.id, verification.id);
    assert_eq!(updated.identifier, verification.identifier);
    assert_eq!(updated.value, verification.value);
    assert_eq!(updated.expires_at, verification.expires_at);
}

#[tokio::test]
async fn update_missing_verification_returns_none() {
    let database = create_database().await.unwrap();
    let verification = fixtures::verification();

    let updated = database.update_verification(verification).await.unwrap();

    assert!(updated.is_none());
}

// -------------------- Delete Verification --------------------

#[tokio::test]
async fn delete_verification_by_id() {
    let database = create_database().await.unwrap();
    let verification = database
        .create_verification(fixtures::verification())
        .await
        .unwrap();

    let id = verification.id.to_string();

    let deleted = database
        .delete_verification(VerificationDeleteFilter::Id(&id))
        .await
        .unwrap();

    assert!(deleted);

    let found = database
        .find_verification(VerificationLookup::Id(&id))
        .await
        .unwrap();

    assert!(found.is_none());
}

#[tokio::test]
async fn delete_verifications_by_identifier() {
    let database = create_database().await.unwrap();

    let mut first = fixtures::verification();
    first.identifier = "shared-identifier".to_string();

    let mut second = fixtures::verification();
    second.identifier = "shared-identifier".to_string();

    database.create_verification(first).await.unwrap();
    database.create_verification(second).await.unwrap();

    let deleted = database
        .delete_verification(VerificationDeleteFilter::Identifier("shared-identifier"))
        .await
        .unwrap();

    assert!(deleted);
}

#[tokio::test]
async fn delete_missing_verification_returns_false() {
    let database = create_database().await.unwrap();
    let id = uuid::Uuid::new_v4().to_string();

    let deleted = database
        .delete_verification(VerificationDeleteFilter::Id(&id))
        .await
        .unwrap();

    assert!(!deleted);
}

// -------------------- Consume Verification --------------------

#[tokio::test]
async fn consume_verification() {
    let database = create_database().await.unwrap();
    let verification = database
        .create_verification(fixtures::verification())
        .await
        .unwrap();

    let consumed = database
        .consume_verification(&verification.identifier)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(consumed.id, verification.id);
    assert_eq!(consumed.identifier, verification.identifier);
    assert_eq!(consumed.value, verification.value);

    // Consuming it again must return None.
    let consumed_again = database
        .consume_verification(&verification.identifier)
        .await
        .unwrap();

    assert!(consumed_again.is_none());
}

#[tokio::test]
async fn consume_missing_verification_returns_none() {
    let database = create_database().await.unwrap();

    let consumed = database
        .consume_verification("nonexistent-identifier")
        .await
        .unwrap();

    assert!(consumed.is_none());
}
