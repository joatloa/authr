pub mod email;
pub mod oauth;

mod sign_out;
pub use sign_out::*;

// ------------------------ Metadata Config ------------------------

#[derive(Debug, Clone)]
pub struct MetadataConfig {
    /// Request IP address.
    pub ip_address: Option<String>,

    /// Request User-Agent.
    pub user_agent: Option<String>,
}
