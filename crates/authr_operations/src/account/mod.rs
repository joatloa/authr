mod linking;
mod queries;

pub use linking::*;
pub use queries::*;

// ------------------------ Account Summary ------------------------
use chrono::Utc;
use serde::Serialize;
use uuid::Uuid;

use authr_common::types::Account;

use crate::utils::parse_scopes;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: Uuid,
    pub provider_id: String,
    pub account_id: String,
    pub user_id: Uuid,
    pub scopes: Option<Vec<String>>,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

impl From<&Account> for AccountSummary {
    fn from(account: &Account) -> Self {
        Self {
            id: account.id,
            provider_id: account.provider_id.clone(),
            account_id: account.account_id.clone(),
            user_id: account.user_id,
            scopes: account.scope.as_deref().map(parse_scopes),
            created_at: account.created_at,
            updated_at: account.updated_at,
        }
    }
}
