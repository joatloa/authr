mod get_session;
mod list_sessions;
mod revoke_other_sessions;
mod revoke_session;
mod revoke_sessions;

pub use get_session::*;
pub use list_sessions::*;
pub use revoke_other_sessions::*;
pub use revoke_session::*;
pub use revoke_sessions::*;

// -------------------- Types --------------------
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokeSessionResponse {
    pub success: bool,
}
