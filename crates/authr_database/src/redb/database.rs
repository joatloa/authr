use async_trait::async_trait;
use chrono::{Duration, Utc};
use redb::{Database, ReadableDatabase, TableDefinition, backends::InMemoryBackend};

use authr_common::types::{Account, Session, User, Verification};
use authr_core::database::{
    AccountDeleteFilter, AccountListFilter, AccountLookup, AuthDatabase, AuthDatabaseError,
    AuthDatabaseResult, SessionDeleteFilter, SessionListFilter, SessionLookup, UserDeleteFilter,
    UserLookupFilter, VerificationDeleteFilter, VerificationLookup,
};

use crate::redb::{
    error::map_redb_error,
    utils::{add_id, get, get_ids, insert, provider_account_key, remove, remove_id, replace},
};

// -------------------- Table Definitions --------------------

pub(crate) type JsonTable = TableDefinition<'static, &'static str, &'static [u8]>;

pub(crate) const USERS: JsonTable = TableDefinition::new("users");
pub(crate) const SESSIONS: JsonTable = TableDefinition::new("sessions");
pub(crate) const ACCOUNTS: JsonTable = TableDefinition::new("accounts");
pub(crate) const VERIFICATIONS: JsonTable = TableDefinition::new("verifications");

// ----- Indexes
const USERS_BY_EMAIL: JsonTable = TableDefinition::new("users_by_email");
const SESSIONS_BY_TOKEN: JsonTable = TableDefinition::new("sessions_by_token");
const SESSIONS_BY_USER: JsonTable = TableDefinition::new("sessions_by_user");
const ACCOUNTS_BY_PROVIDER: JsonTable = TableDefinition::new("accounts_by_provider");
const ACCOUNTS_BY_USER: JsonTable = TableDefinition::new("accounts_by_user");
const VERIFICATIONS_BY_IDENTIFIER: JsonTable = TableDefinition::new("verifications_by_identifier");

// -------------------- Database --------------------

#[derive(Debug)]
/// redb-backed implementation of the authentication database.
pub struct RedbDatabase {
    database: Database,
}

impl RedbDatabase {
    /// Creates a new in-memory authentication database.
    ///
    /// Data is volatile and is lost when the database is dropped.
    pub fn new() -> AuthDatabaseResult<Self> {
        let database = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(|error| AuthDatabaseError::Connection(error.to_string()))?;

        let transaction = database.begin_write().map_err(map_redb_error)?;

        {
            transaction.open_table(USERS).map_err(map_redb_error)?;
            transaction.open_table(SESSIONS).map_err(map_redb_error)?;
            transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
            transaction
                .open_table(VERIFICATIONS)
                .map_err(map_redb_error)?;

            transaction
                .open_table(USERS_BY_EMAIL)
                .map_err(map_redb_error)?;
            transaction
                .open_table(SESSIONS_BY_TOKEN)
                .map_err(map_redb_error)?;
            transaction
                .open_table(SESSIONS_BY_USER)
                .map_err(map_redb_error)?;
            transaction
                .open_table(ACCOUNTS_BY_PROVIDER)
                .map_err(map_redb_error)?;
            transaction
                .open_table(ACCOUNTS_BY_USER)
                .map_err(map_redb_error)?;
            transaction
                .open_table(VERIFICATIONS_BY_IDENTIFIER)
                .map_err(map_redb_error)?;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(Self { database })
    }
}

// -------------------- AuthDatabase Implementation --------------------

#[async_trait]
impl AuthDatabase for RedbDatabase {
    // -------------------- Users --------------------

    async fn create_user(&self, mut user: User) -> AuthDatabaseResult<User> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        {
            let mut users = transaction.open_table(USERS).map_err(map_redb_error)?;
            let mut emails = transaction
                .open_table(USERS_BY_EMAIL)
                .map_err(map_redb_error)?;

            let id = user.id.to_string();

            if get::<User>(&users, &id)?.is_some() || get::<String>(&emails, &user.email)?.is_some()
            {
                return Err(AuthDatabaseError::Conflict);
            }

            let now = Utc::now();
            user.created_at = now;
            user.updated_at = now;

            insert(&mut users, &id, &user)?;
            insert(&mut emails, &user.email, &id)?;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(user)
    }

    async fn create_user_with_account(
        &self,
        mut user: User,
        mut account: Account,
    ) -> AuthDatabaseResult<(User, Account)> {
        if account.user_id != user.id {
            return Err(AuthDatabaseError::Conflict);
        }

        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        {
            let mut users = transaction.open_table(USERS).map_err(map_redb_error)?;
            let mut users_by_email = transaction
                .open_table(USERS_BY_EMAIL)
                .map_err(map_redb_error)?;

            let mut accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
            let mut accounts_by_provider = transaction
                .open_table(ACCOUNTS_BY_PROVIDER)
                .map_err(map_redb_error)?;
            let mut accounts_by_user = transaction
                .open_table(ACCOUNTS_BY_USER)
                .map_err(map_redb_error)?;

            let user_id = user.id.to_string();
            let account_id = account.id.to_string();
            let provider_key = provider_account_key(&account.provider_id, &account.account_id);

            // Check primary and secondary key conflicts.
            if get::<User>(&users, &user_id)?.is_some()
                || get::<String>(&users_by_email, &user.email)?.is_some()
                || get::<Account>(&accounts, &account_id)?.is_some()
                || get::<String>(&accounts_by_provider, &provider_key)?.is_some()
            {
                return Err(AuthDatabaseError::Conflict);
            }

            let now = Utc::now();

            user.created_at = now;
            user.updated_at = now;

            account.created_at = now;
            account.updated_at = now;

            // Insert primary records.
            insert(&mut users, &user_id, &user)?;
            insert(&mut accounts, &account_id, &account)?;

            // Maintain secondary indexes.
            insert(&mut users_by_email, &user.email, &user_id)?;
            insert(&mut accounts_by_provider, &provider_key, &account_id)?;
            add_id(&mut accounts_by_user, &user_id, &account_id)?;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok((user, account))
    }

    async fn find_user(&self, query: UserLookupFilter<'_>) -> AuthDatabaseResult<Option<User>> {
        let transaction = self.database.begin_read().map_err(map_redb_error)?;

        match query {
            UserLookupFilter::Id(id) => {
                let users = transaction.open_table(USERS).map_err(map_redb_error)?;
                get(&users, id)
            }
            UserLookupFilter::Email(email) => {
                let emails = transaction
                    .open_table(USERS_BY_EMAIL)
                    .map_err(map_redb_error)?;
                let Some(id) = get::<String>(&emails, email)? else {
                    return Ok(None);
                };

                let users = transaction.open_table(USERS).map_err(map_redb_error)?;
                get(&users, &id)
            }
        }
    }

    async fn update_user(&self, user: User) -> AuthDatabaseResult<Option<User>> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let updated;

        {
            let mut users = transaction.open_table(USERS).map_err(map_redb_error)?;
            let mut emails = transaction
                .open_table(USERS_BY_EMAIL)
                .map_err(map_redb_error)?;

            let id = user.id.to_string();

            let Some(mut existing) = get::<User>(&users, &id)? else {
                return Ok(None);
            };

            if let Some(other_id) = get::<String>(&emails, &user.email)?
                && other_id != id
            {
                return Err(AuthDatabaseError::Conflict);
            }

            if existing.email != user.email {
                remove(&mut emails, &existing.email)?;
                insert(&mut emails, &user.email, &id)?;
            }

            existing.name = user.name;
            existing.email = user.email;
            existing.email_verified = user.email_verified;
            existing.image = user.image;
            existing.updated_at = Utc::now();

            replace(&mut users, &id, &existing)?;
            updated = existing;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(Some(updated))
    }

    async fn delete_user(&self, query: UserDeleteFilter<'_>) -> AuthDatabaseResult<bool> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let user_ids = {
            let users = transaction.open_table(USERS).map_err(map_redb_error)?;

            match query {
                UserDeleteFilter::Id(id) => {
                    if get::<User>(&users, id)?.is_some() {
                        vec![id.to_string()]
                    } else {
                        Vec::new()
                    }
                }
                UserDeleteFilter::Email(email) => {
                    let emails = transaction
                        .open_table(USERS_BY_EMAIL)
                        .map_err(map_redb_error)?;

                    get::<String>(&emails, email)?.into_iter().collect()
                }
            }
        };

        for id in &user_ids {
            let user = {
                let users = transaction.open_table(USERS).map_err(map_redb_error)?;
                get::<User>(&users, id)?
            };

            if let Some(user) = user {
                let mut users = transaction.open_table(USERS).map_err(map_redb_error)?;
                let mut emails = transaction
                    .open_table(USERS_BY_EMAIL)
                    .map_err(map_redb_error)?;

                remove(&mut users, id)?;
                remove(&mut emails, &user.email)?;
            }

            let session_ids = {
                let sessions_by_user = transaction
                    .open_table(SESSIONS_BY_USER)
                    .map_err(map_redb_error)?;
                get_ids(&sessions_by_user, id)?
            };

            for session_id in &session_ids {
                let session = {
                    let sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;
                    get::<Session>(&sessions, session_id)?
                };

                if let Some(session) = session {
                    let mut sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;
                    let mut tokens = transaction
                        .open_table(SESSIONS_BY_TOKEN)
                        .map_err(map_redb_error)?;

                    remove(&mut sessions, session_id)?;
                    remove(&mut tokens, &session.token)?;
                }
            }

            {
                let mut sessions_by_user = transaction
                    .open_table(SESSIONS_BY_USER)
                    .map_err(map_redb_error)?;
                remove(&mut sessions_by_user, id)?;
            }

            let account_ids = {
                let accounts_by_user = transaction
                    .open_table(ACCOUNTS_BY_USER)
                    .map_err(map_redb_error)?;
                get_ids(&accounts_by_user, id)?
            };

            for account_id in &account_ids {
                let account = {
                    let accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
                    get::<Account>(&accounts, account_id)?
                };

                if let Some(account) = account {
                    let mut accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
                    let mut providers = transaction
                        .open_table(ACCOUNTS_BY_PROVIDER)
                        .map_err(map_redb_error)?;

                    remove(&mut accounts, account_id)?;
                    remove(
                        &mut providers,
                        &provider_account_key(&account.provider_id, &account.account_id),
                    )?;
                }
            }

            {
                let mut accounts_by_user = transaction
                    .open_table(ACCOUNTS_BY_USER)
                    .map_err(map_redb_error)?;
                remove(&mut accounts_by_user, id)?;
            }
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(!user_ids.is_empty())
    }

    // -------------------- Sessions --------------------

    async fn create_session(
        &self,
        mut session: Session,
        lifetime: Duration,
    ) -> AuthDatabaseResult<Session> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        {
            let mut sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;
            let mut tokens = transaction
                .open_table(SESSIONS_BY_TOKEN)
                .map_err(map_redb_error)?;
            let mut sessions_by_user = transaction
                .open_table(SESSIONS_BY_USER)
                .map_err(map_redb_error)?;

            let id = session.id.to_string();

            if get::<Session>(&sessions, &id)?.is_some()
                || get::<String>(&tokens, &session.token)?.is_some()
            {
                return Err(AuthDatabaseError::Conflict);
            }

            let now = Utc::now();
            session.created_at = now;
            session.updated_at = now;
            session.expires_at = now + lifetime;

            insert(&mut sessions, &id, &session)?;
            insert(&mut tokens, &session.token, &id)?;
            add_id(&mut sessions_by_user, &session.user_id.to_string(), &id)?;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(session)
    }

    async fn find_session(&self, query: SessionLookup<'_>) -> AuthDatabaseResult<Option<Session>> {
        let transaction = self.database.begin_read().map_err(map_redb_error)?;

        let mut session = match query {
            SessionLookup::TokenHash(token_hash) => {
                let tokens = transaction
                    .open_table(SESSIONS_BY_TOKEN)
                    .map_err(map_redb_error)?;

                let Some(id) = get::<String>(&tokens, token_hash)? else {
                    return Ok(None);
                };

                let sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;

                get::<Session>(&sessions, &id)?
            }
        };

        if let Some(session) = &mut session {
            session.token.clear();
        }

        Ok(session)
    }

    async fn find_sessions(
        &self,
        query: SessionListFilter<'_>,
    ) -> AuthDatabaseResult<Vec<Session>> {
        let transaction = self.database.begin_read().map_err(map_redb_error)?;

        let (user_id, excluded_id) = match query {
            SessionListFilter::UserId(user_id) => (user_id, None),
            SessionListFilter::UserIdExcept {
                user_id,
                session_id,
            } => (user_id, Some(session_id)),
        };

        let sessions_by_user = transaction
            .open_table(SESSIONS_BY_USER)
            .map_err(map_redb_error)?;
        let ids = get_ids(&sessions_by_user, user_id)?;

        let sessions_table = transaction.open_table(SESSIONS).map_err(map_redb_error)?;

        let mut sessions = Vec::new();

        for id in ids {
            if excluded_id == Some(id.as_str()) {
                continue;
            }

            if let Some(mut session) = get::<Session>(&sessions_table, &id)? {
                session.token.clear();
                sessions.push(session);
            }
        }

        Ok(sessions)
    }

    async fn update_session(&self, session: Session) -> AuthDatabaseResult<Option<Session>> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let updated;

        {
            let mut sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;
            let id = session.id.to_string();

            let Some(mut existing) = get::<Session>(&sessions, &id)? else {
                return Ok(None);
            };

            existing.expires_at = session.expires_at;
            existing.ip_address = session.ip_address;
            existing.user_agent = session.user_agent;
            existing.updated_at = Utc::now();

            replace(&mut sessions, &id, &existing)?;
            updated = existing;
        }

        transaction.commit().map_err(map_redb_error)?;

        let mut updated = updated;
        updated.token.clear();

        Ok(Some(updated))
    }

    async fn delete_session(&self, query: SessionDeleteFilter<'_>) -> AuthDatabaseResult<bool> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let ids_to_delete = match query {
            SessionDeleteFilter::TokenHash(token_hash) => {
                let tokens = transaction
                    .open_table(SESSIONS_BY_TOKEN)
                    .map_err(map_redb_error)?;

                get::<String>(&tokens, token_hash)?
                    .into_iter()
                    .collect::<Vec<_>>()
            }
            SessionDeleteFilter::UserId(user_id) => {
                let sessions_by_user = transaction
                    .open_table(SESSIONS_BY_USER)
                    .map_err(map_redb_error)?;
                get_ids(&sessions_by_user, user_id)?
            }
            SessionDeleteFilter::UserIdExcept {
                user_id,
                session_id,
            } => {
                let sessions_by_user = transaction
                    .open_table(SESSIONS_BY_USER)
                    .map_err(map_redb_error)?;

                get_ids(&sessions_by_user, user_id)?
                    .into_iter()
                    .filter(|id| id != session_id)
                    .collect()
            }
        };

        for id in &ids_to_delete {
            let session = {
                let sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;
                get::<Session>(&sessions, id)?
            };

            if let Some(session) = session {
                let mut sessions = transaction.open_table(SESSIONS).map_err(map_redb_error)?;
                let mut tokens = transaction
                    .open_table(SESSIONS_BY_TOKEN)
                    .map_err(map_redb_error)?;
                let mut sessions_by_user = transaction
                    .open_table(SESSIONS_BY_USER)
                    .map_err(map_redb_error)?;

                remove(&mut sessions, id)?;
                remove(&mut tokens, &session.token)?;
                remove_id(&mut sessions_by_user, &session.user_id.to_string(), id)?;
            }
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(!ids_to_delete.is_empty())
    }

    // -------------------- Accounts --------------------

    async fn create_account(&self, mut account: Account) -> AuthDatabaseResult<Account> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        {
            let mut accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
            let mut providers = transaction
                .open_table(ACCOUNTS_BY_PROVIDER)
                .map_err(map_redb_error)?;
            let mut accounts_by_user = transaction
                .open_table(ACCOUNTS_BY_USER)
                .map_err(map_redb_error)?;

            let id = account.id.to_string();
            let provider_key = provider_account_key(&account.provider_id, &account.account_id);

            if get::<Account>(&accounts, &id)?.is_some()
                || get::<String>(&providers, &provider_key)?.is_some()
            {
                return Err(AuthDatabaseError::Conflict);
            }

            let now = Utc::now();
            account.created_at = now;
            account.updated_at = now;

            insert(&mut accounts, &id, &account)?;
            insert(&mut providers, &provider_key, &id)?;
            add_id(&mut accounts_by_user, &account.user_id.to_string(), &id)?;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(account)
    }

    async fn find_account(&self, query: AccountLookup<'_>) -> AuthDatabaseResult<Option<Account>> {
        let transaction = self.database.begin_read().map_err(map_redb_error)?;

        let id = match query {
            AccountLookup::Id(id) => id.to_string(),
            AccountLookup::Provider {
                provider_id,
                account_id,
            } => {
                let providers = transaction
                    .open_table(ACCOUNTS_BY_PROVIDER)
                    .map_err(map_redb_error)?;

                let key = provider_account_key(provider_id, account_id);

                let Some(id) = get::<String>(&providers, &key)? else {
                    return Ok(None);
                };

                id
            }
        };

        let accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;

        get(&accounts, &id)
    }

    async fn find_accounts(
        &self,
        query: AccountListFilter<'_>,
    ) -> AuthDatabaseResult<Vec<Account>> {
        let transaction = self.database.begin_read().map_err(map_redb_error)?;

        let user_id = match query {
            AccountListFilter::UserId(user_id) => user_id,
        };

        let accounts_by_user = transaction
            .open_table(ACCOUNTS_BY_USER)
            .map_err(map_redb_error)?;
        let ids = get_ids(&accounts_by_user, user_id)?;

        let accounts_table = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;

        let mut accounts = Vec::new();

        for id in ids {
            if let Some(account) = get::<Account>(&accounts_table, &id)? {
                accounts.push(account);
            }
        }

        Ok(accounts)
    }

    async fn update_account(&self, account: Account) -> AuthDatabaseResult<Option<Account>> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let updated;

        {
            let mut accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
            let mut providers = transaction
                .open_table(ACCOUNTS_BY_PROVIDER)
                .map_err(map_redb_error)?;
            let mut accounts_by_user = transaction
                .open_table(ACCOUNTS_BY_USER)
                .map_err(map_redb_error)?;

            let id = account.id.to_string();

            let Some(mut existing) = get::<Account>(&accounts, &id)? else {
                return Ok(None);
            };

            let new_provider_key = provider_account_key(&account.provider_id, &account.account_id);

            if let Some(other_id) = get::<String>(&providers, &new_provider_key)?
                && other_id != id
            {
                return Err(AuthDatabaseError::Conflict);
            }

            let old_provider_key =
                provider_account_key(&existing.provider_id, &existing.account_id);

            if old_provider_key != new_provider_key {
                remove(&mut providers, &old_provider_key)?;
                insert(&mut providers, &new_provider_key, &id)?;
            }

            if existing.user_id != account.user_id {
                remove_id(&mut accounts_by_user, &existing.user_id.to_string(), &id)?;
                add_id(&mut accounts_by_user, &account.user_id.to_string(), &id)?;
            }

            existing.user_id = account.user_id;
            existing.account_id = account.account_id;
            existing.provider_id = account.provider_id;
            existing.access_token = account.access_token;
            existing.refresh_token = account.refresh_token;
            existing.access_token_expires_at = account.access_token_expires_at;
            existing.refresh_token_expires_at = account.refresh_token_expires_at;
            existing.scope = account.scope;
            existing.id_token = account.id_token;
            existing.password_hash = account.password_hash;
            existing.updated_at = Utc::now();

            replace(&mut accounts, &id, &existing)?;
            updated = existing;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(Some(updated))
    }

    async fn delete_account(&self, query: AccountDeleteFilter<'_>) -> AuthDatabaseResult<bool> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let ids_to_delete = match query {
            AccountDeleteFilter::Id(id) => vec![id.to_string()],
            AccountDeleteFilter::Provider {
                provider_id,
                account_id,
            } => {
                let providers = transaction
                    .open_table(ACCOUNTS_BY_PROVIDER)
                    .map_err(map_redb_error)?;

                get::<String>(&providers, &provider_account_key(provider_id, account_id))?
                    .into_iter()
                    .collect()
            }
            AccountDeleteFilter::UserId(user_id) => {
                let accounts_by_user = transaction
                    .open_table(ACCOUNTS_BY_USER)
                    .map_err(map_redb_error)?;
                get_ids(&accounts_by_user, user_id)?
            }
        };

        let mut deleted = false;

        for id in &ids_to_delete {
            let account = {
                let accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
                get::<Account>(&accounts, id)?
            };

            if let Some(account) = account {
                let mut accounts = transaction.open_table(ACCOUNTS).map_err(map_redb_error)?;
                let mut providers = transaction
                    .open_table(ACCOUNTS_BY_PROVIDER)
                    .map_err(map_redb_error)?;
                let mut accounts_by_user = transaction
                    .open_table(ACCOUNTS_BY_USER)
                    .map_err(map_redb_error)?;

                remove(&mut accounts, id)?;
                remove(
                    &mut providers,
                    &provider_account_key(&account.provider_id, &account.account_id),
                )?;
                remove_id(&mut accounts_by_user, &account.user_id.to_string(), id)?;

                deleted = true;
            }
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(deleted)
    }

    // -------------------- Verifications --------------------

    async fn create_verification(
        &self,
        mut verification: Verification,
    ) -> AuthDatabaseResult<Verification> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        {
            let mut verifications = transaction
                .open_table(VERIFICATIONS)
                .map_err(map_redb_error)?;
            let mut identifiers = transaction
                .open_table(VERIFICATIONS_BY_IDENTIFIER)
                .map_err(map_redb_error)?;

            let id = verification.id.to_string();

            if get::<Verification>(&verifications, &id)?.is_some() {
                return Err(AuthDatabaseError::Conflict);
            }

            let now = Utc::now();
            verification.created_at = now;
            verification.updated_at = now;

            insert(&mut verifications, &id, &verification)?;
            add_id(&mut identifiers, &verification.identifier, &id)?;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(verification)
    }

    async fn find_verification(
        &self,
        query: VerificationLookup<'_>,
    ) -> AuthDatabaseResult<Option<Verification>> {
        let transaction = self.database.begin_read().map_err(map_redb_error)?;

        match query {
            VerificationLookup::Id(id) => {
                let verifications = transaction
                    .open_table(VERIFICATIONS)
                    .map_err(map_redb_error)?;
                get(&verifications, id)
            }
            VerificationLookup::Identifier(identifier) => {
                let identifiers = transaction
                    .open_table(VERIFICATIONS_BY_IDENTIFIER)
                    .map_err(map_redb_error)?;

                let ids = get_ids(&identifiers, identifier)?;

                let Some(id) = ids.first() else {
                    return Ok(None);
                };

                let verifications = transaction
                    .open_table(VERIFICATIONS)
                    .map_err(map_redb_error)?;

                get(&verifications, id)
            }
        }
    }

    async fn update_verification(
        &self,
        verification: Verification,
    ) -> AuthDatabaseResult<Option<Verification>> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let updated;

        {
            let mut verifications = transaction
                .open_table(VERIFICATIONS)
                .map_err(map_redb_error)?;
            let mut identifiers = transaction
                .open_table(VERIFICATIONS_BY_IDENTIFIER)
                .map_err(map_redb_error)?;

            let id = verification.id.to_string();

            let Some(mut existing) = get::<Verification>(&verifications, &id)? else {
                return Ok(None);
            };

            if existing.identifier != verification.identifier {
                remove_id(&mut identifiers, &existing.identifier, &id)?;
                add_id(&mut identifiers, &verification.identifier, &id)?;
            }

            existing.identifier = verification.identifier;
            existing.value = verification.value;
            existing.expires_at = verification.expires_at;
            existing.updated_at = Utc::now();

            replace(&mut verifications, &id, &existing)?;
            updated = existing;
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(Some(updated))
    }

    async fn delete_verification(
        &self,
        query: VerificationDeleteFilter<'_>,
    ) -> AuthDatabaseResult<bool> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let ids_to_delete = match query {
            VerificationDeleteFilter::Id(id) => vec![id.to_string()],
            VerificationDeleteFilter::Identifier(identifier) => {
                let identifiers = transaction
                    .open_table(VERIFICATIONS_BY_IDENTIFIER)
                    .map_err(map_redb_error)?;
                get_ids(&identifiers, identifier)?
            }
        };

        let mut deleted = false;

        for id in &ids_to_delete {
            let verification = {
                let verifications = transaction
                    .open_table(VERIFICATIONS)
                    .map_err(map_redb_error)?;
                get::<Verification>(&verifications, id)?
            };

            if let Some(verification) = verification {
                let mut verifications = transaction
                    .open_table(VERIFICATIONS)
                    .map_err(map_redb_error)?;
                let mut identifiers = transaction
                    .open_table(VERIFICATIONS_BY_IDENTIFIER)
                    .map_err(map_redb_error)?;

                remove(&mut verifications, id)?;
                remove_id(&mut identifiers, &verification.identifier, id)?;

                deleted = true;
            }
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(deleted)
    }

    async fn consume_verification(
        &self,
        identifier: &str,
    ) -> AuthDatabaseResult<Option<Verification>> {
        let transaction = self.database.begin_write().map_err(map_redb_error)?;

        let mut consumed;

        {
            let mut verifications = transaction
                .open_table(VERIFICATIONS)
                .map_err(map_redb_error)?;
            let mut identifiers = transaction
                .open_table(VERIFICATIONS_BY_IDENTIFIER)
                .map_err(map_redb_error)?;

            let ids = get_ids(&identifiers, identifier)?;

            if let Some(id) = ids.first() {
                consumed = get::<Verification>(&verifications, id)?;

                if consumed.is_some() {
                    remove(&mut verifications, id)?;
                    remove_id(&mut identifiers, identifier, id)?;
                } else {
                    consumed = None;
                }
            } else {
                consumed = None;
            }
        }

        transaction.commit().map_err(map_redb_error)?;

        Ok(consumed)
    }
}
