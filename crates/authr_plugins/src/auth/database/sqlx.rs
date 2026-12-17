use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

use authr_core::{AuthrStore, crypto::AuthrCrypto};

use crate::{
    auth::{
        database::{
            operations::AuthDatabaseOperations,
            rows::{
                account_from_row, session_from_row, session_token_hash_from_row, user_from_row,
                verification_from_row,
            },
            schema::{
                AccountColumns, AuthColumns, SessionColumns, UserColumns, VerificationColumns,
            },
        },
        types::{Account, Session, User, Verification},
    },
    common::{
        DatabaseOperationsError, Dialect, SqlValue, SqlxPool, Statement, consume, delete_stmt,
        execute, execute_in_transaction, fetch_all, fetch_optional, insert_additional, insert_stmt,
        select_stmt, update_additional, update_stmt,
    },
};

// -------------------- Entity Statements --------------------

// ----- Users
fn user_select(dialect: Dialect, u: &UserColumns) -> Statement {
    select_stmt(
        dialect,
        &u.table,
        &[
            &u.id,
            &u.name,
            &u.email,
            &u.email_verified,
            &u.image,
            &u.created_at,
            &u.updated_at,
        ],
        &u.additional_fields,
    )
}
fn user_insert(
    dialect: Dialect,
    u: &UserColumns,
    user: &User,
) -> Result<Statement, DatabaseOperationsError> {
    let mut values = vec![
        (u.id.column(), SqlValue::text(user.id.to_string())),
        (u.name.column(), SqlValue::text(user.name.as_str())),
        (u.email.column(), SqlValue::text(user.email.as_str())),
        (
            u.email_verified.column(),
            SqlValue::flag(user.email_verified),
        ),
        (u.image.column(), SqlValue::Text(user.image.clone())),
        (u.created_at.column(), SqlValue::timestamp(user.created_at)),
        (u.updated_at.column(), SqlValue::timestamp(user.updated_at)),
    ];
    values.extend(insert_additional(
        &u.additional_fields,
        &user.additional_fields,
    )?);

    Ok(insert_stmt(dialect, &u.table, values))
}
fn user_update(
    dialect: Dialect,
    u: &UserColumns,
    user: &User,
) -> Result<Statement, DatabaseOperationsError> {
    let mut sets = vec![
        (u.name.column(), SqlValue::text(user.name.as_str())),
        (u.email.column(), SqlValue::text(user.email.as_str())),
        (
            u.email_verified.column(),
            SqlValue::flag(user.email_verified),
        ),
        (u.image.column(), SqlValue::Text(user.image.clone())),
        (u.updated_at.column(), SqlValue::timestamp(user.updated_at)),
    ];
    sets.extend(update_additional(
        &u.additional_fields,
        &user.additional_fields,
    )?);

    Ok(update_stmt(
        dialect,
        &u.table,
        sets,
        u.id.column(),
        user.id.to_string(),
    ))
}

// ----- Sessions
fn session_select(dialect: Dialect, s: &SessionColumns) -> Statement {
    // `token_hash` is selected so verifiers can check the raw token against the
    // stored hash; the session row mapper ignores it.
    select_stmt(
        dialect,
        &s.table,
        &[
            &s.id,
            &s.user_id,
            &s.token_hash,
            &s.expires_at,
            &s.ip_address,
            &s.user_agent,
            &s.created_at,
            &s.updated_at,
        ],
        &s.additional_fields,
    )
}
/// `session.token` must already hold the token hash.
fn session_insert(
    dialect: Dialect,
    s: &SessionColumns,
    session: &Session,
) -> Result<Statement, DatabaseOperationsError> {
    let mut values = vec![
        (s.id.column(), SqlValue::text(session.id.to_string())),
        (
            s.user_id.column(),
            SqlValue::text(session.user_id.to_string()),
        ),
        (
            s.token_hash.column(),
            SqlValue::text(session.token.as_str()),
        ),
        (
            s.expires_at.column(),
            SqlValue::timestamp(session.expires_at),
        ),
        (
            s.ip_address.column(),
            SqlValue::Text(session.ip_address.clone()),
        ),
        (
            s.user_agent.column(),
            SqlValue::Text(session.user_agent.clone()),
        ),
        (
            s.created_at.column(),
            SqlValue::timestamp(session.created_at),
        ),
        (
            s.updated_at.column(),
            SqlValue::timestamp(session.updated_at),
        ),
    ];
    values.extend(insert_additional(
        &s.additional_fields,
        &session.additional_fields,
    )?);

    Ok(insert_stmt(dialect, &s.table, values))
}
fn session_update(
    dialect: Dialect,
    s: &SessionColumns,
    session: &Session,
) -> Result<Statement, DatabaseOperationsError> {
    let mut sets = vec![
        (
            s.expires_at.column(),
            SqlValue::timestamp(session.expires_at),
        ),
        (
            s.ip_address.column(),
            SqlValue::Text(session.ip_address.clone()),
        ),
        (
            s.user_agent.column(),
            SqlValue::Text(session.user_agent.clone()),
        ),
        (
            s.updated_at.column(),
            SqlValue::timestamp(session.updated_at),
        ),
    ];
    sets.extend(update_additional(
        &s.additional_fields,
        &session.additional_fields,
    )?);

    Ok(update_stmt(
        dialect,
        &s.table,
        sets,
        s.id.column(),
        session.id.to_string(),
    ))
}

// ----- Accounts
/// Encrypted forms of the sensitive account columns.
struct EncryptedTokens {
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
}
fn encrypt_tokens(
    crypto: &AuthrCrypto,
    account: &Account,
) -> Result<EncryptedTokens, DatabaseOperationsError> {
    Ok(EncryptedTokens {
        access_token: crypto.encrypt_optional(account.access_token.as_deref())?,
        refresh_token: crypto.encrypt_optional(account.refresh_token.as_deref())?,
        id_token: crypto.encrypt_optional(account.id_token.as_deref())?,
    })
}
fn account_select(dialect: Dialect, a: &AccountColumns) -> Statement {
    select_stmt(
        dialect,
        &a.table,
        &[
            &a.id,
            &a.user_id,
            &a.account_id,
            &a.provider_id,
            &a.access_token,
            &a.refresh_token,
            &a.access_token_expires_at,
            &a.refresh_token_expires_at,
            &a.scope,
            &a.id_token,
            &a.password_hash,
            &a.created_at,
            &a.updated_at,
        ],
        &a.additional_fields,
    )
}
fn account_insert(
    dialect: Dialect,
    a: &AccountColumns,
    account: &Account,
    tokens: &EncryptedTokens,
) -> Result<Statement, DatabaseOperationsError> {
    let mut values = vec![
        (a.id.column(), SqlValue::text(account.id.to_string())),
        (
            a.user_id.column(),
            SqlValue::text(account.user_id.to_string()),
        ),
        (
            a.account_id.column(),
            SqlValue::text(account.account_id.as_str()),
        ),
        (
            a.provider_id.column(),
            SqlValue::text(account.provider_id.as_str()),
        ),
        (
            a.access_token.column(),
            SqlValue::Text(tokens.access_token.clone()),
        ),
        (
            a.refresh_token.column(),
            SqlValue::Text(tokens.refresh_token.clone()),
        ),
        (
            a.access_token_expires_at.column(),
            SqlValue::optional_timestamp(account.access_token_expires_at),
        ),
        (
            a.refresh_token_expires_at.column(),
            SqlValue::optional_timestamp(account.refresh_token_expires_at),
        ),
        (a.scope.column(), SqlValue::Text(account.scope.clone())),
        (a.id_token.column(), SqlValue::Text(tokens.id_token.clone())),
        (
            a.password_hash.column(),
            SqlValue::Text(account.password_hash.clone()),
        ),
        (
            a.created_at.column(),
            SqlValue::timestamp(account.created_at),
        ),
        (
            a.updated_at.column(),
            SqlValue::timestamp(account.updated_at),
        ),
    ];
    values.extend(insert_additional(
        &a.additional_fields,
        &account.additional_fields,
    )?);

    Ok(insert_stmt(dialect, &a.table, values))
}
fn account_update(
    dialect: Dialect,
    a: &AccountColumns,
    account: &Account,
    tokens: &EncryptedTokens,
) -> Result<Statement, DatabaseOperationsError> {
    let mut sets = vec![
        (
            a.user_id.column(),
            SqlValue::text(account.user_id.to_string()),
        ),
        (
            a.account_id.column(),
            SqlValue::text(account.account_id.as_str()),
        ),
        (
            a.provider_id.column(),
            SqlValue::text(account.provider_id.as_str()),
        ),
        (
            a.access_token.column(),
            SqlValue::Text(tokens.access_token.clone()),
        ),
        (
            a.refresh_token.column(),
            SqlValue::Text(tokens.refresh_token.clone()),
        ),
        (
            a.access_token_expires_at.column(),
            SqlValue::optional_timestamp(account.access_token_expires_at),
        ),
        (
            a.refresh_token_expires_at.column(),
            SqlValue::optional_timestamp(account.refresh_token_expires_at),
        ),
        (a.scope.column(), SqlValue::Text(account.scope.clone())),
        (a.id_token.column(), SqlValue::Text(tokens.id_token.clone())),
        (
            a.password_hash.column(),
            SqlValue::Text(account.password_hash.clone()),
        ),
        (
            a.updated_at.column(),
            SqlValue::timestamp(account.updated_at),
        ),
    ];
    sets.extend(update_additional(
        &a.additional_fields,
        &account.additional_fields,
    )?);

    Ok(update_stmt(
        dialect,
        &a.table,
        sets,
        a.id.column(),
        account.id.to_string(),
    ))
}

// ----- Verifications
fn verification_select(dialect: Dialect, v: &VerificationColumns) -> Statement {
    select_stmt(
        dialect,
        &v.table,
        &[
            &v.id,
            &v.identifier,
            &v.value,
            &v.expires_at,
            &v.created_at,
            &v.updated_at,
        ],
        &v.additional_fields,
    )
}
/// `verification.identifier` must already be hashed and `encrypted_value`
/// already encrypted.
fn verification_insert(
    dialect: Dialect,
    v: &VerificationColumns,
    verification: &Verification,
    encrypted_value: &str,
) -> Result<Statement, DatabaseOperationsError> {
    let mut values = vec![
        (v.id.column(), SqlValue::text(verification.id.to_string())),
        (
            v.identifier.column(),
            SqlValue::text(verification.identifier.as_str()),
        ),
        (v.value.column(), SqlValue::text(encrypted_value)),
        (
            v.expires_at.column(),
            SqlValue::timestamp(verification.expires_at),
        ),
        (
            v.created_at.column(),
            SqlValue::timestamp(verification.created_at),
        ),
        (
            v.updated_at.column(),
            SqlValue::timestamp(verification.updated_at),
        ),
    ];
    values.extend(insert_additional(
        &v.additional_fields,
        &verification.additional_fields,
    )?);

    Ok(insert_stmt(dialect, &v.table, values))
}
/// `verification.identifier` must already be hashed and `encrypted_value`
/// already encrypted.
fn verification_update(
    dialect: Dialect,
    v: &VerificationColumns,
    verification: &Verification,
    encrypted_value: &str,
) -> Result<Statement, DatabaseOperationsError> {
    let mut sets = vec![
        (
            v.identifier.column(),
            SqlValue::text(verification.identifier.as_str()),
        ),
        (v.value.column(), SqlValue::text(encrypted_value)),
        (
            v.expires_at.column(),
            SqlValue::timestamp(verification.expires_at),
        ),
        (
            v.updated_at.column(),
            SqlValue::timestamp(verification.updated_at),
        ),
    ];
    sets.extend(update_additional(
        &v.additional_fields,
        &verification.additional_fields,
    )?);

    Ok(update_stmt(
        dialect,
        &v.table,
        sets,
        v.id.column(),
        verification.id.to_string(),
    ))
}

// -------------------- AuthDatabaseOperations --------------------

#[async_trait]
impl AuthDatabaseOperations for AuthrStore<SqlxPool> {
    // -------------------- Users --------------------
    async fn create_user(&self, mut user_data: User) -> Result<User, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let now = Utc::now();
        user_data.created_at = now;
        user_data.updated_at = now;

        let insert = user_insert(dialect, &schema.user, &user_data)?;
        execute(self.pool(), &insert).await?;

        Ok(user_data)
    }
    async fn create_user_with_credential(
        &self,
        user_data: User,
        password_hash: String,
    ) -> Result<User, DatabaseOperationsError> {
        let account_data = Account::new_credential(user_data.id, password_hash);
        self.create_user_with_account(user_data, account_data).await
    }
    async fn create_user_with_social_account(
        &self,
        user_data: User,
        provider_id: String,
        account_id: String,
        access_token: Option<String>,
        refresh_token: Option<String>,
        access_token_expires_at: Option<DateTime<Utc>>,
        refresh_token_expires_at: Option<DateTime<Utc>>,
        scope: Option<String>,
        id_token: Option<String>,
    ) -> Result<User, DatabaseOperationsError> {
        let account_data = Account::new_social(
            user_data.id,
            provider_id,
            account_id,
            access_token,
            refresh_token,
            access_token_expires_at,
            refresh_token_expires_at,
            scope,
            id_token,
        );
        self.create_user_with_account(user_data, account_data).await
    }
    async fn create_user_with_account(
        &self,
        mut user_data: User,
        mut account_data: Account,
    ) -> Result<User, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        if user_data.id != account_data.user_id {
            return Err(DatabaseOperationsError::InvalidData(
                "account.user_id must match user.id".to_owned(),
            ));
        }

        let now = Utc::now();
        user_data.created_at = now;
        user_data.updated_at = now;
        account_data.created_at = now;
        account_data.updated_at = now;

        let tokens = encrypt_tokens(self.crypto(), &account_data)?;

        // Both statements are built (and their fields validated) before the
        // transaction opens, then written atomically.
        let statements = [
            user_insert(dialect, &schema.user, &user_data)?,
            account_insert(dialect, &schema.account, &account_data, &tokens)?,
        ];
        execute_in_transaction(self.pool(), &statements).await?;

        Ok(user_data)
    }
    async fn find_user_by_id(
        &self,
        user_id: &str,
    ) -> Result<Option<User>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = user_select(dialect, &schema.user);
        select.filter(vec![(
            &schema.user.id.column(),
            "=",
            SqlValue::text(user_id),
        )]);

        fetch_optional(self.pool(), &select)
            .await?
            .map(|row| user_from_row(&row, &schema.user))
            .transpose()
    }
    async fn find_user_by_email(
        &self,
        email_value: &str,
    ) -> Result<Option<User>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = user_select(dialect, &schema.user);
        select.filter(vec![(
            &schema.user.email.column(),
            "=",
            SqlValue::text(email_value),
        )]);

        fetch_optional(self.pool(), &select)
            .await?
            .map(|row| user_from_row(&row, &schema.user))
            .transpose()
    }
    async fn update_user(
        &self,
        mut user_data: User,
    ) -> Result<Option<User>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        user_data.updated_at = Utc::now();

        let update = user_update(dialect, &schema.user, &user_data)?;
        let affected = execute(self.pool(), &update).await?;

        Ok((affected > 0).then_some(user_data))
    }
    async fn delete_user_by_id(&self, user_id: &str) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.user.table,
            vec![(&schema.user.id.column(), "=", SqlValue::text(user_id))],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn delete_user_by_email(
        &self,
        email_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.user.table,
            vec![(
                &schema.user.email.column(),
                "=",
                SqlValue::text(email_value),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }

    // -------------------- Sessions --------------------
    async fn create_session(
        &self,
        mut session_data: Session,
        lifetime: Duration,
    ) -> Result<Session, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let raw_token = session_data.token.clone();
        session_data.token = self.hash_session_token(&raw_token)?;

        let now = Utc::now();
        session_data.created_at = now;
        session_data.updated_at = now;
        session_data.expires_at = now + lifetime;

        let insert = session_insert(dialect, &schema.session, &session_data)?;
        execute(self.pool(), &insert).await?;

        session_data.token = raw_token;
        Ok(session_data)
    }
    async fn find_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<Session>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = session_select(dialect, &schema.session);
        select.filter(vec![(
            &schema.session.token_hash.column(),
            "=",
            SqlValue::text(self.hash_session_token(raw_token)?),
        )]);

        let Some(row) = fetch_optional(self.pool(), &select).await? else {
            return Ok(None);
        };

        let stored_hash = session_token_hash_from_row(&row, &schema.session)?;
        if !self.verify_session_token(raw_token, &stored_hash)? {
            return Ok(None);
        }

        session_from_row(&row, &schema.session, raw_token).map(Some)
    }
    async fn find_sessions_by_user_id(
        &self,
        user_id_value: &str,
    ) -> Result<Vec<Session>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = session_select(dialect, &schema.session);
        select.filter(vec![(
            &schema.session.user_id.column(),
            "=",
            SqlValue::text(user_id_value),
        )]);

        // Only hashes are stored, so listed sessions carry no raw token.
        fetch_all(self.pool(), &select)
            .await?
            .iter()
            .map(|row| session_from_row(row, &schema.session, ""))
            .collect()
    }
    async fn find_other_sessions(
        &self,
        user_id_value: &str,
        session_id_value: &str,
    ) -> Result<Vec<Session>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = session_select(dialect, &schema.session);
        select.filter(vec![
            (
                &schema.session.user_id.column(),
                "=",
                SqlValue::text(user_id_value),
            ),
            (
                &schema.session.id.column(),
                "<>",
                SqlValue::text(session_id_value),
            ),
        ]);

        fetch_all(self.pool(), &select)
            .await?
            .iter()
            .map(|row| session_from_row(row, &schema.session, ""))
            .collect()
    }
    async fn update_session(
        &self,
        mut session_data: Session,
    ) -> Result<Option<Session>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        session_data.updated_at = Utc::now();

        let update = session_update(dialect, &schema.session, &session_data)?;
        let affected = execute(self.pool(), &update).await?;

        Ok((affected > 0).then_some(session_data))
    }
    async fn delete_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let token_hash = self.hash_session_token(raw_token)?;

        let delete = delete_stmt(
            dialect,
            &schema.session.table,
            vec![(
                &schema.session.token_hash.column(),
                "=",
                SqlValue::text(token_hash),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn delete_user_sessions(
        &self,
        user_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.session.table,
            vec![(
                &schema.session.user_id.column(),
                "=",
                SqlValue::text(user_id_value),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn delete_other_sessions(
        &self,
        user_id_value: &str,
        session_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.session.table,
            vec![
                (
                    &schema.session.user_id.column(),
                    "=",
                    SqlValue::text(user_id_value),
                ),
                (
                    &schema.session.id.column(),
                    "<>",
                    SqlValue::text(session_id_value),
                ),
            ],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn consume_session_by_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<Session>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let token_hash = self.hash_session_token(raw_token)?;

        let mut select = session_select(dialect, &schema.session);
        select.filter(vec![(
            &schema.session.token_hash.column(),
            "=",
            SqlValue::text(token_hash),
        )]);

        let result = consume(
            self.pool(),
            &select,
            |row| {
                let stored_hash = session_token_hash_from_row(row, &schema.session)?;

                if !self.verify_session_token(raw_token, &stored_hash)? {
                    return Err(DatabaseOperationsError::NotFound);
                }

                session_from_row(row, &schema.session, raw_token)
            },
            |session: &Session| session.id.to_string(),
            |id| {
                delete_stmt(
                    dialect,
                    &schema.session.table,
                    vec![(&schema.session.id.column(), "=", SqlValue::text(id))],
                )
            },
        )
        .await;

        match result {
            Err(DatabaseOperationsError::NotFound) => Ok(None),
            result => result,
        }
    }

    // -------------------- Accounts --------------------
    async fn create_account(
        &self,
        mut account_data: Account,
    ) -> Result<Account, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let now = Utc::now();
        account_data.created_at = now;
        account_data.updated_at = now;

        let tokens = encrypt_tokens(self.crypto(), &account_data)?;

        let insert = account_insert(dialect, &schema.account, &account_data, &tokens)?;
        execute(self.pool(), &insert).await?;

        Ok(account_data)
    }
    async fn find_account_by_id(
        &self,
        account_id_value: &str,
    ) -> Result<Option<Account>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = account_select(dialect, &schema.account);
        select.filter(vec![(
            &schema.account.id.column(),
            "=",
            SqlValue::text(account_id_value),
        )]);

        fetch_optional(self.pool(), &select)
            .await?
            .map(|row| account_from_row(&row, &schema.account, self.crypto()))
            .transpose()
    }
    async fn find_account_by_provider(
        &self,
        provider_id_value: &str,
        account_id_value: &str,
    ) -> Result<Option<Account>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = account_select(dialect, &schema.account);
        select.filter(vec![
            (
                &schema.account.provider_id.column(),
                "=",
                SqlValue::text(provider_id_value),
            ),
            (
                &schema.account.account_id.column(),
                "=",
                SqlValue::text(account_id_value),
            ),
        ]);

        fetch_optional(self.pool(), &select)
            .await?
            .map(|row| account_from_row(&row, &schema.account, self.crypto()))
            .transpose()
    }
    async fn find_accounts_by_user_id(
        &self,
        user_id_value: &str,
    ) -> Result<Vec<Account>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = account_select(dialect, &schema.account);
        select.filter(vec![(
            &schema.account.user_id.column(),
            "=",
            SqlValue::text(user_id_value),
        )]);

        fetch_all(self.pool(), &select)
            .await?
            .iter()
            .map(|row| account_from_row(row, &schema.account, self.crypto()))
            .collect()
    }
    async fn update_account(
        &self,
        mut account_data: Account,
    ) -> Result<Option<Account>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        account_data.updated_at = Utc::now();

        let tokens = encrypt_tokens(self.crypto(), &account_data)?;

        let update = account_update(dialect, &schema.account, &account_data, &tokens)?;
        let affected = execute(self.pool(), &update).await?;

        Ok((affected > 0).then_some(account_data))
    }
    async fn delete_account_by_id(
        &self,
        account_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.account.table,
            vec![(
                &schema.account.id.column(),
                "=",
                SqlValue::text(account_id_value),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn delete_accounts_by_user_id(
        &self,
        user_id_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.account.table,
            vec![(
                &schema.account.user_id.column(),
                "=",
                SqlValue::text(user_id_value),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }

    // -------------------- Verifications --------------------
    async fn create_verification(
        &self,
        mut verification_data: Verification,
    ) -> Result<Verification, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        verification_data.identifier =
            self.hash_verification_identifier(&verification_data.identifier)?;
        let encrypted_value = self.encrypt(&verification_data.value)?;

        let now = Utc::now();
        verification_data.created_at = now;
        verification_data.updated_at = now;

        let insert = verification_insert(
            dialect,
            &schema.verification,
            &verification_data,
            &encrypted_value,
        )?;
        execute(self.pool(), &insert).await?;

        Ok(verification_data)
    }
    async fn find_verification_by_id(
        &self,
        verification_id: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let mut select = verification_select(dialect, &schema.verification);
        select.filter(vec![(
            &schema.verification.id.column(),
            "=",
            SqlValue::text(verification_id),
        )]);

        fetch_optional(self.pool(), &select)
            .await?
            .map(|row| verification_from_row(&row, &schema.verification, self.crypto()))
            .transpose()
    }
    async fn find_verification_by_identifier(
        &self,
        identifier_value: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let identifier_hash = self.hash_verification_identifier(identifier_value)?;

        let mut select = verification_select(dialect, &schema.verification);
        select.filter(vec![(
            &schema.verification.identifier.column(),
            "=",
            SqlValue::text(identifier_hash),
        )]);

        let verification = fetch_optional(self.pool(), &select)
            .await?
            .map(|row| verification_from_row(&row, &schema.verification, self.crypto()))
            .transpose()?;

        match verification {
            Some(verification)
                if self.verify_verification_identifier(
                    identifier_value,
                    &verification.identifier,
                )? =>
            {
                Ok(Some(verification))
            }
            _ => Ok(None),
        }
    }
    async fn update_verification(
        &self,
        mut verification_data: Verification,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        // The identifier is already hashed; it is stored as given.
        let encrypted_value = self.encrypt(&verification_data.value)?;
        verification_data.updated_at = Utc::now();

        let update = verification_update(
            dialect,
            &schema.verification,
            &verification_data,
            &encrypted_value,
        )?;
        let affected = execute(self.pool(), &update).await?;

        Ok((affected > 0).then_some(verification_data))
    }
    async fn delete_verification_by_id(
        &self,
        verification_id: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let delete = delete_stmt(
            dialect,
            &schema.verification.table,
            vec![(
                &schema.verification.id.column(),
                "=",
                SqlValue::text(verification_id),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn delete_verifications_by_identifier(
        &self,
        identifier_value: &str,
    ) -> Result<bool, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let identifier_hash = self.hash_verification_identifier(identifier_value)?;

        let delete = delete_stmt(
            dialect,
            &schema.verification.table,
            vec![(
                &schema.verification.identifier.column(),
                "=",
                SqlValue::text(identifier_hash),
            )],
        );

        Ok(execute(self.pool(), &delete).await? > 0)
    }
    async fn consume_verification(
        &self,
        identifier_value: &str,
    ) -> Result<Option<Verification>, DatabaseOperationsError> {
        let schema = self.extension::<AuthColumns>().ok_or_else(|| {
            DatabaseOperationsError::InvalidSchema(
                "Authentication schema has not been initialized".into(),
            )
        })?;
        let dialect = Dialect::of(self.pool());

        let identifier_hash = self.hash_verification_identifier(identifier_value)?;

        let mut select = verification_select(dialect, &schema.verification);
        select.filter(vec![(
            &schema.verification.identifier.column(),
            "=",
            SqlValue::text(identifier_hash),
        )]);

        let result = consume(
            self.pool(),
            &select,
            |row| {
                let verification = verification_from_row(row, &schema.verification, self.crypto())?;

                if !self
                    .verify_verification_identifier(identifier_value, &verification.identifier)?
                {
                    return Err(DatabaseOperationsError::NotFound);
                }

                Ok(verification)
            },
            |verification: &Verification| verification.id.to_string(),
            |id| {
                delete_stmt(
                    dialect,
                    &schema.verification.table,
                    vec![(&schema.verification.id.column(), "=", SqlValue::text(id))],
                )
            },
        )
        .await;

        match result {
            Err(DatabaseOperationsError::NotFound) => Ok(None),
            result => result,
        }
    }
}
