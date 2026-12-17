use std::fmt;

use authr_core::crypto::generate_random_token;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

pub type AdditionalFields = serde_json::Map<String, serde_json::Value>;

// -------------------- User -------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    pub email_verified: bool,
    pub image: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(flatten)]
    #[schema(value_type = Object)]
    pub additional_fields: AdditionalFields,
}

impl User {
    /// Creates a user with a new UUID and default timestamps.
    pub fn new(name: String, email: String, email_verified: bool, image: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name,
            email,
            email_verified,
            image,
            ..Default::default()
        }
    }
}

// -------------------- Account -------------------------

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
/// A user's authentication identity, either a password credential or OAuth account.
pub struct Account {
    pub id: Uuid,
    pub user_id: Uuid,
    pub account_id: String,
    /// Provider identifier; `credential` is reserved for password accounts.
    pub provider_id: String,

    /// OAuth access token, when applicable.
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub refresh_token_expires_at: Option<DateTime<Utc>>,
    pub scope: Option<String>,
    /// OpenID Connect ID token, when provided.
    pub id_token: Option<String>,

    /// Password hash for credential accounts (Argon2id by default).
    pub password_hash: Option<String>,

    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,

    #[serde(flatten)]
    pub additional_fields: AdditionalFields,
}
impl Account {
    /// Creates a verification (`created_at` and `updated_at` are defaulted)
    pub fn new_credential(user_id: Uuid, password_hash: String) -> Self {
        Self {
            id: Uuid::new_v4(),
            user_id,
            account_id: user_id.to_string(),
            provider_id: "credential".to_string(),
            password_hash: Some(password_hash),
            ..Default::default()
        }
    }
    /// Creates a verification (`created_at` and `updated_at` are defaulted)
    pub fn new_social(
        user_id: Uuid,
        provider_id: String,
        account_id: String,
        access_token: Option<String>,
        refresh_token: Option<String>,
        access_token_expires_at: Option<DateTime<Utc>>,
        refresh_token_expires_at: Option<DateTime<Utc>>,
        scope: Option<String>,
        id_token: Option<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            user_id,
            provider_id,
            account_id,
            access_token,
            refresh_token,
            access_token_expires_at,
            refresh_token_expires_at,
            scope,
            id_token,
            ..Default::default()
        }
    }
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("account_id", &self.account_id)
            .field("provider_id", &self.provider_id)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_token_expires_at", &self.access_token_expires_at)
            .field("refresh_token_expires_at", &self.refresh_token_expires_at)
            .field("scope", &self.scope)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

// -------------------- Verification -------------------------

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub id: Uuid,
    pub identifier: String,
    /// Verification payload.
    pub value: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,

    #[serde(flatten)]
    pub additional_fields: AdditionalFields,
}
impl Verification {
    /// Creates a verification (`created_at` and `updated_at` are defaulted)
    pub fn new(identifier: String, value: String, expires_at: DateTime<Utc>) -> Self {
        Verification {
            id: Uuid::new_v4(),
            identifier,
            value,
            expires_at,
            ..Default::default()
        }
    }
}

impl fmt::Debug for Verification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verification")
            .field("id", &self.id)
            .field("identifier", &self.identifier)
            .field("value", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

// -------------------- Session -------------------------

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    /// Raw session token returned to the client
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,

    #[serde(flatten)]
    pub additional_fields: AdditionalFields,
}
impl Session {
    /// Creates a session with a new UUID and random raw token. (`created_at`, `updated_at` and `expires_at` are defaulted)
    pub fn new(user_id: Uuid, ip_address: Option<String>, user_agent: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            user_id,
            token: generate_random_token(),
            ip_address,
            user_agent,
            ..Default::default()
        }
    }
}
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("ip_address", &self.ip_address)
            .field("user_agent", &self.user_agent)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}
