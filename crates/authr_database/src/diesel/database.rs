use async_trait::async_trait;
use chrono::{Duration, Utc};
use diesel::prelude::*;
use diesel_async::{
    AsyncConnection, RunQueryDsl,
    pooled_connection::{
        AsyncDieselConnectionManager,
        deadpool::{Object, Pool},
    },
};

#[cfg(feature = "mysql")]
use diesel_async::AsyncMysqlConnection;

#[cfg(feature = "postgres")]
use diesel_async::AsyncPgConnection;

#[cfg(feature = "sqlite")]
use diesel_async::sync_connection_wrapper::SyncConnectionWrapper;

#[cfg(feature = "sqlite")]
use diesel::sqlite::SqliteConnection;

use authr_common::types::{Account, Session, User, Verification};
use authr_core::database::{
    AccountDeleteFilter, AccountListFilter, AccountLookup, AuthDatabase, AuthDatabaseError,
    AuthDatabaseResult, SessionDeleteFilter, SessionListFilter, SessionLookup, UserDeleteFilter,
    UserLookupFilter, VerificationDeleteFilter, VerificationLookup,
};

use super::{
    error::map_diesel_error,
    migrations::run_pending_migrations,
    models::{
        AccountRow, NewAccount, NewSession, NewUser, NewVerification, SessionRow, UserRow,
        VerificationRow,
    },
    schema::{account, session, user, verification},
};

// -------------------- Database Connection --------------------

#[derive(diesel::MultiConnection)]
#[diesel_async]
pub enum AnyConnection {
    #[cfg(feature = "mysql")]
    Mysql(AsyncMysqlConnection),

    #[cfg(feature = "postgres")]
    Postgres(AsyncPgConnection),

    #[cfg(feature = "sqlite")]
    Sqlite(SyncConnectionWrapper<SqliteConnection>),
}

pub type AnyConnectionPool = Pool<AnyConnection>;

// -------------------- Diesel Database --------------------

/// Diesel-backed implementation of the AuthDatabase contract.
pub struct DieselDatabase {
    pool: AnyConnectionPool,
}

impl DieselDatabase {
    /// Creates a database adapter from an existing asynchronous connection pool.
    pub fn new(pool: AnyConnectionPool) -> Self {
        Self { pool }
    }

    /// Creates a database adapter from a database connection URL.
    ///
    /// Initializes the asynchronous connection pool and runs pending migrations
    /// before returning the database adapter.
    pub async fn from_url(url: &str) -> AuthDatabaseResult<Self> {
        let manager = AsyncDieselConnectionManager::<AnyConnection>::new(url);

        let pool = Pool::builder(manager)
            .build()
            .map_err(|error| AuthDatabaseError::Connection(error.to_string()))?;

        run_pending_migrations(&pool).await?;

        Ok(Self::new(pool))
    }

    /// Acquires a connection from the asynchronous pool.
    pub async fn connection(&self) -> AuthDatabaseResult<Object<AnyConnection>> {
        self.pool
            .get()
            .await
            .map_err(|error| AuthDatabaseError::Connection(error.to_string()))
    }
}

#[async_trait]
impl AuthDatabase for DieselDatabase {
    // -------------------- Users --------------------
    async fn create_user(&self, mut user_data: User) -> AuthDatabaseResult<User> {
        let mut conn = self.connection().await?;

        let now = Utc::now();

        user_data.created_at = now;
        user_data.updated_at = now;

        let id = user_data.id.to_string();

        let new_user = NewUser {
            id: &id,
            name: &user_data.name,
            email: &user_data.email,
            emailVerified: if user_data.email_verified { 1 } else { 0 },
            image: user_data.image.as_deref(),
            createdAt: user_data.created_at.naive_utc(),
            updatedAt: user_data.updated_at.naive_utc(),
        };

        diesel::insert_into(user::table)
            .values(&new_user)
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        Ok(user_data)
    }
    async fn create_user_with_account(
        &self,
        mut user_data: User,
        mut account_data: Account,
    ) -> AuthDatabaseResult<(User, Account)> {
        if account_data.user_id != user_data.id {
            return Err(AuthDatabaseError::Conflict);
        }

        let mut conn = self.connection().await?;

        let now = Utc::now();

        user_data.created_at = now;
        user_data.updated_at = now;

        account_data.created_at = now;
        account_data.updated_at = now;

        let user_id = user_data.id.to_string();
        let account_id = account_data.id.to_string();
        let account_user_id = account_data.user_id.to_string();

        let new_user = NewUser {
            id: &user_id,
            name: &user_data.name,
            email: &user_data.email,
            emailVerified: if user_data.email_verified { 1 } else { 0 },
            image: user_data.image.as_deref(),
            createdAt: user_data.created_at.naive_utc(),
            updatedAt: user_data.updated_at.naive_utc(),
        };

        let new_account = NewAccount {
            id: &account_id,
            userId: &account_user_id,
            accountId: &account_data.account_id,
            providerId: &account_data.provider_id,
            accessToken: account_data.access_token.as_deref(),
            refreshToken: account_data.refresh_token.as_deref(),
            accessTokenExpiresAt: account_data
                .access_token_expires_at
                .map(|time| time.naive_utc()),
            refreshTokenExpiresAt: account_data
                .refresh_token_expires_at
                .map(|time| time.naive_utc()),
            scope: account_data.scope.as_deref(),
            idToken: account_data.id_token.as_deref(),
            passwordHash: account_data.password_hash.as_deref(),
            createdAt: account_data.created_at.naive_utc(),
            updatedAt: account_data.updated_at.naive_utc(),
        };

        conn.transaction::<_, diesel::result::Error, _>(async |conn| {
            diesel::insert_into(user::table)
                .values(&new_user)
                .execute(conn)
                .await?;

            diesel::insert_into(account::table)
                .values(&new_account)
                .execute(conn)
                .await?;

            Ok(())
        })
        .await
        .map_err(map_diesel_error)?;

        Ok((user_data, account_data))
    }
    async fn find_user(&self, filter: UserLookupFilter<'_>) -> AuthDatabaseResult<Option<User>> {
        let mut conn = self.connection().await?;

        let row = match filter {
            UserLookupFilter::Id(id) => user::table
                .filter(user::id.eq(id))
                .select(UserRow::as_select())
                .first::<UserRow>(&mut conn)
                .await
                .optional(),
            UserLookupFilter::Email(email) => user::table
                .filter(user::email.eq(email))
                .select(UserRow::as_select())
                .first::<UserRow>(&mut conn)
                .await
                .optional(),
        }
        .map_err(map_diesel_error)?;

        Ok(row.map(User::from))
    }
    async fn update_user(&self, mut user_data: User) -> AuthDatabaseResult<Option<User>> {
        let mut conn = self.connection().await?;

        user_data.updated_at = Utc::now();

        let id = user_data.id.to_string();

        let affected = diesel::update(user::table.filter(user::id.eq(&id)))
            .set((
                user::name.eq(&user_data.name),
                user::email.eq(&user_data.email),
                user::emailVerified.eq(if user_data.email_verified { 1 } else { 0 }),
                user::image.eq(user_data.image.as_deref()),
                user::updatedAt.eq(user_data.updated_at.naive_utc()),
            ))
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        if affected == 0 {
            return Ok(None);
        }

        Ok(Some(user_data))
    }
    async fn delete_user(&self, filter: UserDeleteFilter<'_>) -> AuthDatabaseResult<bool> {
        let mut conn = self.connection().await?;

        let affected = match filter {
            UserDeleteFilter::Id(id) => {
                diesel::delete(user::table.filter(user::id.eq(id)))
                    .execute(&mut conn)
                    .await
            }
            UserDeleteFilter::Email(email) => {
                diesel::delete(user::table.filter(user::email.eq(email)))
                    .execute(&mut conn)
                    .await
            }
        }
        .map_err(map_diesel_error)?;

        Ok(affected > 0)
    }

    // -------------------- Sessions --------------------
    async fn create_session(
        &self,
        mut session_data: Session,
        lifetime: Duration,
    ) -> AuthDatabaseResult<Session> {
        let mut conn = self.connection().await?;

        let now = Utc::now();

        session_data.created_at = now;
        session_data.updated_at = now;
        session_data.expires_at = now + lifetime;

        let id = session_data.id.to_string();
        let user_id = session_data.user_id.to_string();

        let new_session = NewSession {
            id: &id,
            userId: &user_id,
            tokenHash: &session_data.token,
            expiresAt: session_data.expires_at.naive_utc(),
            ipAddress: session_data.ip_address.as_deref(),
            userAgent: session_data.user_agent.as_deref(),
            createdAt: session_data.created_at.naive_utc(),
            updatedAt: session_data.updated_at.naive_utc(),
        };

        diesel::insert_into(session::table)
            .values(&new_session)
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        Ok(session_data)
    }
    async fn find_session(&self, query: SessionLookup<'_>) -> AuthDatabaseResult<Option<Session>> {
        let mut conn = self.connection().await?;

        let row = match query {
            SessionLookup::TokenHash(token_hash) => session::table
                .filter(session::tokenHash.eq(token_hash))
                .select(SessionRow::as_select())
                .first::<SessionRow>(&mut conn)
                .await
                .optional(),
        }
        .map_err(map_diesel_error)?;

        Ok(row.map(|row| {
            let mut session = Session::from(row);
            session.token.clear();
            session
        }))
    }
    async fn find_sessions(
        &self,
        query: SessionListFilter<'_>,
    ) -> AuthDatabaseResult<Vec<Session>> {
        let mut conn = self.connection().await?;

        let rows = match query {
            SessionListFilter::UserId(user_id) => {
                session::table
                    .filter(session::userId.eq(user_id))
                    .select(SessionRow::as_select())
                    .load::<SessionRow>(&mut conn)
                    .await
            }
            SessionListFilter::UserIdExcept {
                user_id,
                session_id,
            } => {
                session::table
                    .filter(session::userId.eq(user_id))
                    .filter(session::id.ne(session_id))
                    .select(SessionRow::as_select())
                    .load::<SessionRow>(&mut conn)
                    .await
            }
        }
        .map_err(map_diesel_error)?;

        Ok(rows
            .into_iter()
            .map(|row| {
                let mut session = Session::from(row);
                session.token.clear();
                session
            })
            .collect())
    }
    async fn update_session(
        &self,
        mut session_data: Session,
    ) -> AuthDatabaseResult<Option<Session>> {
        let mut conn = self.connection().await?;

        session_data.updated_at = Utc::now();

        let id = session_data.id.to_string();

        let affected = diesel::update(session::table.filter(session::id.eq(&id)))
            .set((
                session::expiresAt.eq(session_data.expires_at.naive_utc()),
                session::ipAddress.eq(session_data.ip_address.as_deref()),
                session::userAgent.eq(session_data.user_agent.as_deref()),
                session::updatedAt.eq(session_data.updated_at.naive_utc()),
            ))
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        if affected == 0 {
            return Ok(None);
        }

        Ok(Some(session_data))
    }
    async fn delete_session(&self, query: SessionDeleteFilter<'_>) -> AuthDatabaseResult<bool> {
        let mut conn = self.connection().await?;

        let affected = match query {
            SessionDeleteFilter::TokenHash(token_hash) => {
                diesel::delete(session::table.filter(session::tokenHash.eq(token_hash)))
                    .execute(&mut conn)
                    .await
            }
            SessionDeleteFilter::UserId(user_id) => {
                diesel::delete(session::table.filter(session::userId.eq(user_id)))
                    .execute(&mut conn)
                    .await
            }
            SessionDeleteFilter::UserIdExcept {
                user_id,
                session_id,
            } => {
                diesel::delete(
                    session::table
                        .filter(session::userId.eq(user_id))
                        .filter(session::id.ne(session_id)),
                )
                .execute(&mut conn)
                .await
            }
        }
        .map_err(map_diesel_error)?;

        Ok(affected > 0)
    }

    // -------------------- Accounts --------------------
    async fn create_account(&self, mut account_data: Account) -> AuthDatabaseResult<Account> {
        let mut conn = self.connection().await?;

        let now = Utc::now();

        account_data.created_at = now;
        account_data.updated_at = now;

        let id = account_data.id.to_string();
        let user_id = account_data.user_id.to_string();

        let new_account = NewAccount {
            id: &id,
            userId: &user_id,
            accountId: &account_data.account_id,
            providerId: &account_data.provider_id,
            accessToken: account_data.access_token.as_deref(),
            refreshToken: account_data.refresh_token.as_deref(),
            accessTokenExpiresAt: account_data
                .access_token_expires_at
                .map(|time| time.naive_utc()),
            refreshTokenExpiresAt: account_data
                .refresh_token_expires_at
                .map(|time| time.naive_utc()),
            scope: account_data.scope.as_deref(),
            idToken: account_data.id_token.as_deref(),
            passwordHash: account_data.password_hash.as_deref(),
            createdAt: account_data.created_at.naive_utc(),
            updatedAt: account_data.updated_at.naive_utc(),
        };

        diesel::insert_into(account::table)
            .values(&new_account)
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        Ok(account_data)
    }
    async fn find_account(&self, query: AccountLookup<'_>) -> AuthDatabaseResult<Option<Account>> {
        let mut conn = self.connection().await?;

        let row = match query {
            AccountLookup::Id(id) => account::table
                .filter(account::id.eq(id))
                .select(AccountRow::as_select())
                .first::<AccountRow>(&mut conn)
                .await
                .optional(),
            AccountLookup::Provider {
                provider_id,
                account_id,
            } => account::table
                .filter(account::providerId.eq(provider_id))
                .filter(account::accountId.eq(account_id))
                .select(AccountRow::as_select())
                .first::<AccountRow>(&mut conn)
                .await
                .optional(),
        }
        .map_err(map_diesel_error)?;

        Ok(row.map(Account::from))
    }
    async fn find_accounts(
        &self,
        query: AccountListFilter<'_>,
    ) -> AuthDatabaseResult<Vec<Account>> {
        let mut conn = self.connection().await?;

        let rows = match query {
            AccountListFilter::UserId(user_id) => {
                account::table
                    .filter(account::userId.eq(user_id))
                    .select(AccountRow::as_select())
                    .load::<AccountRow>(&mut conn)
                    .await
            }
        }
        .map_err(map_diesel_error)?;

        Ok(rows.into_iter().map(Account::from).collect())
    }
    async fn update_account(
        &self,
        mut account_data: Account,
    ) -> AuthDatabaseResult<Option<Account>> {
        let mut conn = self.connection().await?;

        account_data.updated_at = Utc::now();

        let id = account_data.id.to_string();
        let user_id = account_data.user_id.to_string();

        let affected = diesel::update(account::table.filter(account::id.eq(&id)))
            .set((
                account::userId.eq(user_id),
                account::accountId.eq(&account_data.account_id),
                account::providerId.eq(&account_data.provider_id),
                account::accessToken.eq(account_data.access_token.as_deref()),
                account::refreshToken.eq(account_data.refresh_token.as_deref()),
                account::accessTokenExpiresAt.eq(account_data
                    .access_token_expires_at
                    .map(|time| time.naive_utc())),
                account::refreshTokenExpiresAt.eq(account_data
                    .refresh_token_expires_at
                    .map(|time| time.naive_utc())),
                account::scope.eq(account_data.scope.as_deref()),
                account::idToken.eq(account_data.id_token.as_deref()),
                account::passwordHash.eq(account_data.password_hash.as_deref()),
                account::updatedAt.eq(account_data.updated_at.naive_utc()),
            ))
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        if affected == 0 {
            return Ok(None);
        }

        Ok(Some(account_data))
    }
    async fn delete_account(&self, query: AccountDeleteFilter<'_>) -> AuthDatabaseResult<bool> {
        let mut conn = self.connection().await?;

        let affected = match query {
            AccountDeleteFilter::Id(id) => {
                diesel::delete(account::table.filter(account::id.eq(id)))
                    .execute(&mut conn)
                    .await
            }
            AccountDeleteFilter::Provider {
                provider_id,
                account_id,
            } => {
                diesel::delete(
                    account::table
                        .filter(account::providerId.eq(provider_id))
                        .filter(account::accountId.eq(account_id)),
                )
                .execute(&mut conn)
                .await
            }
            AccountDeleteFilter::UserId(user_id) => {
                diesel::delete(account::table.filter(account::userId.eq(user_id)))
                    .execute(&mut conn)
                    .await
            }
        }
        .map_err(map_diesel_error)?;

        Ok(affected > 0)
    }

    // -------------------- Verifications --------------------
    async fn create_verification(
        &self,
        mut verification_data: Verification,
    ) -> AuthDatabaseResult<Verification> {
        let mut conn = self.connection().await?;

        let now = Utc::now();

        verification_data.created_at = now;
        verification_data.updated_at = now;

        let id = verification_data.id.to_string();

        let new_verification = NewVerification {
            id: &id,
            identifier: &verification_data.identifier,
            value: &verification_data.value,
            expiresAt: verification_data.expires_at.naive_utc(),
            createdAt: verification_data.created_at.naive_utc(),
            updatedAt: verification_data.updated_at.naive_utc(),
        };

        diesel::insert_into(verification::table)
            .values(&new_verification)
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        Ok(verification_data)
    }
    async fn find_verification(
        &self,
        query: VerificationLookup<'_>,
    ) -> AuthDatabaseResult<Option<Verification>> {
        let mut conn = self.connection().await?;

        let row = match query {
            VerificationLookup::Id(id) => verification::table
                .filter(verification::id.eq(id))
                .select(VerificationRow::as_select())
                .first::<VerificationRow>(&mut conn)
                .await
                .optional(),
            VerificationLookup::Identifier(identifier) => verification::table
                .filter(verification::identifier.eq(identifier))
                .select(VerificationRow::as_select())
                .first::<VerificationRow>(&mut conn)
                .await
                .optional(),
        }
        .map_err(map_diesel_error)?;

        Ok(row.map(Verification::from))
    }
    async fn update_verification(
        &self,
        mut verification_data: Verification,
    ) -> AuthDatabaseResult<Option<Verification>> {
        let mut conn = self.connection().await?;

        verification_data.updated_at = Utc::now();

        let id = verification_data.id.to_string();

        let affected = diesel::update(verification::table.filter(verification::id.eq(&id)))
            .set((
                verification::identifier.eq(&verification_data.identifier),
                verification::value.eq(&verification_data.value),
                verification::expiresAt.eq(verification_data.expires_at.naive_utc()),
                verification::updatedAt.eq(verification_data.updated_at.naive_utc()),
            ))
            .execute(&mut conn)
            .await
            .map_err(map_diesel_error)?;

        if affected == 0 {
            return Ok(None);
        }

        Ok(Some(verification_data))
    }
    async fn delete_verification(
        &self,
        query: VerificationDeleteFilter<'_>,
    ) -> AuthDatabaseResult<bool> {
        let mut conn = self.connection().await?;

        let affected = match query {
            VerificationDeleteFilter::Id(id) => {
                diesel::delete(verification::table.filter(verification::id.eq(id)))
                    .execute(&mut conn)
                    .await
            }
            VerificationDeleteFilter::Identifier(identifier) => {
                diesel::delete(verification::table.filter(verification::identifier.eq(identifier)))
                    .execute(&mut conn)
                    .await
            }
        }
        .map_err(map_diesel_error)?;

        Ok(affected > 0)
    }
    async fn consume_verification(
        &self,
        identifier: &str,
    ) -> AuthDatabaseResult<Option<Verification>> {
        let mut conn = self.connection().await?;

        let result = match &mut *conn {
            #[cfg(feature = "mysql")]
            AnyConnection::Mysql(conn) => {
                conn.transaction::<_, diesel::result::Error, _>(async |conn| {
                    let row = verification::table
                        .filter(verification::identifier.eq(identifier))
                        .select(VerificationRow::as_select())
                        .for_update()
                        .first::<VerificationRow>(conn)
                        .await
                        .optional()?;

                    let Some(row) = row else {
                        return Ok(None);
                    };

                    diesel::delete(verification::table.filter(verification::id.eq(&row.id)))
                        .execute(conn)
                        .await?;

                    Ok(Some(Verification::from(row)))
                })
                .await
            }

            #[cfg(feature = "postgres")]
            AnyConnection::Postgres(conn) => {
                conn.transaction::<_, diesel::result::Error, _>(async |conn| {
                    let row = verification::table
                        .filter(verification::identifier.eq(identifier))
                        .select(VerificationRow::as_select())
                        .for_update()
                        .first::<VerificationRow>(conn)
                        .await
                        .optional()?;

                    let Some(row) = row else {
                        return Ok(None);
                    };

                    diesel::delete(verification::table.filter(verification::id.eq(&row.id)))
                        .execute(conn)
                        .await?;

                    Ok(Some(Verification::from(row)))
                })
                .await
            }

            #[cfg(feature = "sqlite")]
            AnyConnection::Sqlite(conn) => {
                conn.immediate_transaction::<_, diesel::result::Error, _>(async |conn| {
                    let row = verification::table
                        .filter(verification::identifier.eq(identifier))
                        .select(VerificationRow::as_select())
                        .first::<VerificationRow>(conn)
                        .await
                        .optional()?;

                    let Some(row) = row else {
                        return Ok(None);
                    };

                    diesel::delete(verification::table.filter(verification::id.eq(&row.id)))
                        .execute(conn)
                        .await?;

                    Ok(Some(Verification::from(row)))
                })
                .await
            }
        };

        result.map_err(map_diesel_error)
    }
}
