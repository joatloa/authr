mod common;

use common::{backends::create_database, fixtures};

use authr_core::database::{UserDeleteFilter, UserLookupFilter};

// -------------------- Create User --------------------

#[tokio::test]
async fn create_user() {
    let database = create_database().await.unwrap();
    let user = fixtures::user();

    let created = database.create_user(user.clone()).await.unwrap();

    assert_eq!(created.id, user.id);
    assert_eq!(created.name, user.name);
    assert_eq!(created.email, user.email);
    assert_eq!(created.email_verified, user.email_verified);
    assert_eq!(created.image, user.image);
}

#[tokio::test]
async fn create_user_with_duplicate_id_returns_conflict() {
    let database = create_database().await.unwrap();
    let user = fixtures::user();

    database.create_user(user.clone()).await.unwrap();

    let result = database.create_user(user).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn create_user_with_duplicate_email_returns_conflict() {
    let database = create_database().await.unwrap();
    let user = fixtures::user();

    database.create_user(user.clone()).await.unwrap();

    let mut duplicate = fixtures::user();
    duplicate.email = user.email;

    let result = database.create_user(duplicate).await;

    assert!(result.is_err());
}

// -------------------- Find User --------------------

#[tokio::test]
async fn find_user_by_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let id = user.id.to_string();

    let found = database
        .find_user(UserLookupFilter::Id(&id))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.id, user.id);
    assert_eq!(found.email, user.email);
}

#[tokio::test]
async fn find_user_by_email() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();

    let found = database
        .find_user(UserLookupFilter::Email(&user.email))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.id, user.id);
    assert_eq!(found.email, user.email);
}

#[tokio::test]
async fn find_missing_user_returns_none() {
    let database = create_database().await.unwrap();
    let id = uuid::Uuid::new_v4().to_string();

    let found = database.find_user(UserLookupFilter::Id(&id)).await.unwrap();

    assert!(found.is_none());
}

// -------------------- Update User --------------------

#[tokio::test]
async fn update_user() {
    let database = create_database().await.unwrap();
    let mut user = database.create_user(fixtures::user()).await.unwrap();

    user.name = "Updated User".to_string();
    user.email_verified = true;
    user.image = None;

    let updated = database.update_user(user.clone()).await.unwrap().unwrap();

    assert_eq!(updated.id, user.id);
    assert_eq!(updated.name, "Updated User");
    assert!(updated.email_verified);
    assert_eq!(updated.image, None);
}

#[tokio::test]
async fn update_missing_user_returns_none() {
    let database = create_database().await.unwrap();
    let user = fixtures::user();

    let updated = database.update_user(user).await.unwrap();

    assert!(updated.is_none());
}

// -------------------- Delete User --------------------

#[tokio::test]
async fn delete_user_by_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let id = user.id.to_string();

    let deleted = database
        .delete_user(UserDeleteFilter::Id(&id))
        .await
        .unwrap();

    assert!(deleted);

    let found = database.find_user(UserLookupFilter::Id(&id)).await.unwrap();

    assert!(found.is_none());
}

#[tokio::test]
async fn delete_user_by_email() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();

    let deleted = database
        .delete_user(UserDeleteFilter::Email(&user.email))
        .await
        .unwrap();

    assert!(deleted);
}

#[tokio::test]
async fn delete_missing_user_returns_false() {
    let database = create_database().await.unwrap();
    let id = uuid::Uuid::new_v4().to_string();

    let deleted = database
        .delete_user(UserDeleteFilter::Id(&id))
        .await
        .unwrap();

    assert!(!deleted);
}

// -------------------- Cascade Deletion --------------------

#[tokio::test]
async fn delete_user_cascades_sessions_and_accounts() {
    let database = create_database().await.unwrap();

    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    database
        .create_session(fixtures::session(user.id), chrono::Duration::days(7))
        .await
        .unwrap();

    database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    database
        .delete_user(UserDeleteFilter::Id(&user_id))
        .await
        .unwrap();

    let sessions = database
        .find_sessions(authr_core::database::SessionListFilter::UserId(&user_id))
        .await
        .unwrap();

    let accounts = database
        .find_accounts(authr_core::database::AccountListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(sessions.is_empty());
    assert!(accounts.is_empty());
}
