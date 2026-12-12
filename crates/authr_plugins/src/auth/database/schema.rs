// -------------------- Table Schemas --------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserTableSchema {
    pub table: String,
    pub id: String,
    pub name: String,
    pub email: String,
    pub email_verified: String,
    pub image: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionTableSchema {
    pub table: String,
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub expires_at: String,
    pub ip_address: String,
    pub user_agent: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountTableSchema {
    pub table: String,
    pub id: String,
    pub user_id: String,
    pub account_id: String,
    pub provider_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub access_token_expires_at: String,
    pub refresh_token_expires_at: String,
    pub scope: String,
    pub id_token: String,
    pub password_hash: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationTableSchema {
    pub table: String,
    pub id: String,
    pub identifier: String,
    pub value: String,
    pub expires_at: String,
    pub created_at: String,
    pub updated_at: String,
}

// -------------------- Auth Database Schema --------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthDatabaseSchema {
    pub user: UserTableSchema,
    pub session: SessionTableSchema,
    pub account: AccountTableSchema,
    pub verification: VerificationTableSchema,
}

impl Default for AuthDatabaseSchema {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthDatabaseSchema {
    pub fn new() -> Self {
        Self {
            user: UserTableSchema {
                table: "user".to_owned(),
                id: "id".to_owned(),
                name: "name".to_owned(),
                email: "email".to_owned(),
                email_verified: "emailVerified".to_owned(),
                image: "image".to_owned(),
                created_at: "createdAt".to_owned(),
                updated_at: "updatedAt".to_owned(),
            },
            session: SessionTableSchema {
                table: "session".to_owned(),
                id: "id".to_owned(),
                user_id: "userId".to_owned(),
                token_hash: "tokenHash".to_owned(),
                expires_at: "expiresAt".to_owned(),
                ip_address: "ipAddress".to_owned(),
                user_agent: "userAgent".to_owned(),
                created_at: "createdAt".to_owned(),
                updated_at: "updatedAt".to_owned(),
            },
            account: AccountTableSchema {
                table: "account".to_owned(),
                id: "id".to_owned(),
                user_id: "userId".to_owned(),
                account_id: "accountId".to_owned(),
                provider_id: "providerId".to_owned(),
                access_token: "accessToken".to_owned(),
                refresh_token: "refreshToken".to_owned(),
                access_token_expires_at: "accessTokenExpiresAt".to_owned(),
                refresh_token_expires_at: "refreshTokenExpiresAt".to_owned(),
                scope: "scope".to_owned(),
                id_token: "idToken".to_owned(),
                password_hash: "passwordHash".to_owned(),
                created_at: "createdAt".to_owned(),
                updated_at: "updatedAt".to_owned(),
            },
            verification: VerificationTableSchema {
                table: "verification".to_owned(),
                id: "id".to_owned(),
                identifier: "identifier".to_owned(),
                value: "value".to_owned(),
                expires_at: "expiresAt".to_owned(),
                created_at: "createdAt".to_owned(),
                updated_at: "updatedAt".to_owned(),
            },
        }
    }
}
