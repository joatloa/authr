mod common;

use chrono::{Duration, Utc};

use authr_core::database::{SessionDeleteFilter, SessionListFilter, SessionLookup};

use common::{backends::create_database, fixtures};

// -------------------- Create Session --------------------

#[tokio::test]
async fn create_session() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let session = fixtures::session(user.id);

    let created = database
        .create_session(session.clone(), Duration::days(7))
        .await
        .unwrap();

    assert_eq!(created.id, session.id);
    assert_eq!(created.user_id, user.id);
    assert_eq!(created.ip_address, session.ip_address);
    assert_eq!(created.user_agent, session.user_agent);
    assert!(created.expires_at > Utc::now());
}

#[tokio::test]
async fn create_session_with_duplicate_token_returns_conflict() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let session = fixtures::session(user.id);

    database
        .create_session(session.clone(), Duration::days(7))
        .await
        .unwrap();

    let result = database.create_session(session, Duration::days(7)).await;

    assert!(result.is_err());
}

// -------------------- Find Session --------------------

#[tokio::test]
async fn find_session_by_token_hash() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let session = fixtures::session(user.id);
    let token = session.token.clone();

    database
        .create_session(session.clone(), Duration::days(7))
        .await
        .unwrap();

    let found = database
        .find_session(SessionLookup::TokenHash(&token))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.id, session.id);
    assert_eq!(found.user_id, user.id);

    // Retrieved sessions must not expose the stored token hash.
    assert!(found.token.is_empty());
}

#[tokio::test]
async fn find_missing_session_returns_none() {
    let database = create_database().await.unwrap();
    let token = "nonexistent-token-hash";

    let found = database
        .find_session(SessionLookup::TokenHash(token))
        .await
        .unwrap();

    assert!(found.is_none());
}

// -------------------- Find Sessions --------------------

#[tokio::test]
async fn find_sessions_by_user_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let sessions = database
        .find_sessions(SessionListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().all(|session| session.user_id == user.id));
}

#[tokio::test]
async fn find_sessions_excluding_session_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    let first = database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let second = database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let excluded_id = first.id.to_string();

    let sessions = database
        .find_sessions(SessionListFilter::UserIdExcept {
            user_id: &user_id,
            session_id: &excluded_id,
        })
        .await
        .unwrap();

    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, second.id);
}

#[tokio::test]
async fn find_sessions_for_user_without_sessions_returns_empty() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    let sessions = database
        .find_sessions(SessionListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(sessions.is_empty());
}

// -------------------- Update Session --------------------

#[tokio::test]
async fn update_session() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();

    let mut session = fixtures::session(user.id);

    let created = database
        .create_session(session.clone(), Duration::days(7))
        .await
        .unwrap();

    session = created;
    session.expires_at = Utc::now() + Duration::days(14);
    session.ip_address = Some("192.168.1.1".to_string());
    session.user_agent = Some("Updated Test Agent".to_string());

    let updated = database
        .update_session(session.clone())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(updated.id, session.id);
    assert_eq!(updated.user_id, user.id);
    assert_eq!(updated.expires_at, session.expires_at);
    assert_eq!(updated.ip_address, session.ip_address);
    assert_eq!(updated.user_agent, session.user_agent);

    // The original token hash must still identify the session.
    let found = database
        .find_session(SessionLookup::TokenHash(&session.token))
        .await
        .unwrap();

    assert!(found.is_some());
}

#[tokio::test]
async fn update_missing_session_returns_none() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let session = fixtures::session(user.id);

    let updated = database.update_session(session).await.unwrap();

    assert!(updated.is_none());
}

// -------------------- Delete Session --------------------

#[tokio::test]
async fn delete_session_by_token_hash() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let session = database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let deleted = database
        .delete_session(SessionDeleteFilter::TokenHash(&session.token))
        .await
        .unwrap();

    assert!(deleted);

    let found = database
        .find_session(SessionLookup::TokenHash(&session.token))
        .await
        .unwrap();

    assert!(found.is_none());
}

#[tokio::test]
async fn delete_sessions_by_user_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let deleted = database
        .delete_session(SessionDeleteFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(deleted);

    let sessions = database
        .find_sessions(SessionListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(sessions.is_empty());
}

#[tokio::test]
async fn delete_sessions_excluding_session_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    let first = database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let second = database
        .create_session(fixtures::session(user.id), Duration::days(7))
        .await
        .unwrap();

    let excluded_id = first.id.to_string();

    let deleted = database
        .delete_session(SessionDeleteFilter::UserIdExcept {
            user_id: &user_id,
            session_id: &excluded_id,
        })
        .await
        .unwrap();

    assert!(deleted);

    let sessions = database
        .find_sessions(SessionListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, first.id);
    assert_ne!(sessions[0].id, second.id);
}

#[tokio::test]
async fn delete_missing_session_returns_false() {
    let database = create_database().await.unwrap();

    let deleted = database
        .delete_session(SessionDeleteFilter::TokenHash("nonexistent-token-hash"))
        .await
        .unwrap();

    assert!(!deleted);
}
