mod common;

use uuid::Uuid;

use authr_core::database::{AccountDeleteFilter, AccountListFilter, AccountLookup};

use common::{backends::create_database, fixtures};

// -------------------- Create Account --------------------

#[tokio::test]
async fn create_account() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let account = fixtures::account(user.id);

    let created = database.create_account(account.clone()).await.unwrap();

    assert_eq!(created.id, account.id);
    assert_eq!(created.user_id, user.id);
    assert_eq!(created.provider_id, account.provider_id);
    assert_eq!(created.account_id, account.account_id);
    assert_eq!(created.access_token, account.access_token);
}

#[tokio::test]
async fn create_account_with_duplicate_provider_and_account_id_returns_conflict() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let account = fixtures::account(user.id);

    database.create_account(account.clone()).await.unwrap();

    let mut duplicate = fixtures::account(user.id);
    duplicate.provider_id = account.provider_id;
    duplicate.account_id = account.account_id;

    let result = database.create_account(duplicate).await;

    assert!(result.is_err());
}

// -------------------- Find Account --------------------

#[tokio::test]
async fn find_account_by_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let account = database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    let id = account.id.to_string();

    let found = database
        .find_account(AccountLookup::Id(&id))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.id, account.id);
    assert_eq!(found.user_id, user.id);
}

#[tokio::test]
async fn find_account_by_provider() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let account = database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    let found = database
        .find_account(AccountLookup::Provider {
            provider_id: &account.provider_id,
            account_id: &account.account_id,
        })
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.id, account.id);
}

#[tokio::test]
async fn find_missing_account_returns_none() {
    let database = create_database().await.unwrap();
    let id = Uuid::new_v4().to_string();

    let found = database.find_account(AccountLookup::Id(&id)).await.unwrap();

    assert!(found.is_none());
}

// -------------------- Find Accounts --------------------

#[tokio::test]
async fn find_accounts_by_user_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    let accounts = database
        .find_accounts(AccountListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert_eq!(accounts.len(), 2);
    assert!(accounts.iter().all(|account| account.user_id == user.id));
}

#[tokio::test]
async fn find_accounts_for_user_without_accounts_returns_empty() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    let accounts = database
        .find_accounts(AccountListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(accounts.is_empty());
}

// -------------------- Update Account --------------------

#[tokio::test]
async fn update_account() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let mut account = database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    account.access_token = Some("updated-access-token".to_string());
    account.refresh_token = Some("updated-refresh-token".to_string());
    account.scope = Some("openid email".to_string());

    let updated = database
        .update_account(account.clone())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(updated.id, account.id);
    assert_eq!(updated.access_token, account.access_token);
    assert_eq!(updated.refresh_token, account.refresh_token);
    assert_eq!(updated.scope, account.scope);
}

#[tokio::test]
async fn update_missing_account_returns_none() {
    let database = create_database().await.unwrap();
    let account = fixtures::account(Uuid::new_v4());

    let updated = database.update_account(account).await.unwrap();

    assert!(updated.is_none());
}

// -------------------- Delete Account --------------------

#[tokio::test]
async fn delete_account_by_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let account = database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    let id = account.id.to_string();

    let deleted = database
        .delete_account(AccountDeleteFilter::Id(&id))
        .await
        .unwrap();

    assert!(deleted);

    let found = database.find_account(AccountLookup::Id(&id)).await.unwrap();

    assert!(found.is_none());
}

#[tokio::test]
async fn delete_account_by_provider() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let account = database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    let deleted = database
        .delete_account(AccountDeleteFilter::Provider {
            provider_id: &account.provider_id,
            account_id: &account.account_id,
        })
        .await
        .unwrap();

    assert!(deleted);
}

#[tokio::test]
async fn delete_accounts_by_user_id() {
    let database = create_database().await.unwrap();
    let user = database.create_user(fixtures::user()).await.unwrap();
    let user_id = user.id.to_string();

    database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    database
        .create_account(fixtures::account(user.id))
        .await
        .unwrap();

    let deleted = database
        .delete_account(AccountDeleteFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(deleted);

    let accounts = database
        .find_accounts(AccountListFilter::UserId(&user_id))
        .await
        .unwrap();

    assert!(accounts.is_empty());
}

#[tokio::test]
async fn delete_missing_account_returns_false() {
    let database = create_database().await.unwrap();
    let id = Uuid::new_v4().to_string();

    let deleted = database
        .delete_account(AccountDeleteFilter::Id(&id))
        .await
        .unwrap();

    assert!(!deleted);
}
