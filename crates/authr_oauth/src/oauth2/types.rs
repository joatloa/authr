use serde::{Deserialize, Serialize};
use uuid::Uuid;

// -------------------- Provider User --------------------

/// Normalized identity returned by an OAuth provider.
pub struct ProviderUser {
    /// Stable account identifier assigned by the provider.
    pub id: String,

    pub name: Option<String>,
    pub email: Option<String>,
    pub image: Option<String>,

    /// Whether the provider confirms that the email address is verified.
    pub email_verified: bool,
}

// -------------------- OAuth Transaction --------------------

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// OAuth state saved between authorization and callback requests.
pub struct OAuthTransaction {
    /// Identifier of the provider used for this transaction.
    pub provider_id: String,
    /// PKCE verifier paired with the authorization request's challenge.
    pub code_verifier: String,
    /// Optional URL to redirect the user to after authentication.
    pub callback_url: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,

    #[serde(default)]
    pub link: Option<OAuthLinkTransaction>,

    /// HMAC of the browser-binding token associated with this transaction.
    pub browser_binding_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthLinkTransaction {
    pub user_id: Uuid,
    pub session_id: Uuid,
}
