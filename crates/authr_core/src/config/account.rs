use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct AccountConfig {
    /// Whether account linking is enabled.
    pub linking_enabled: bool,

    /// Whether accounts can be linked implicitly during sign-in.
    pub disable_implicit_linking: bool,

    /// Whether the existing local user's email must be verified
    /// before implicit linking can use a provider's verified email.
    pub require_local_email_verified: bool,

    /// Whether accounts with different email addresses can be linked.
    pub allow_different_emails: bool,

    /// Whether users can unlink their last authentication account.
    pub allow_unlinking_all: bool,

    /// Whether provider account information is refreshed during sign-in.
    pub update_account_on_sign_in: bool,

    /// Whether provider profile information is copied to the local user
    /// when linking an account.
    pub update_user_info_on_link: bool,

    /// Providers trusted for implicit account linking.
    pub trusted_providers: HashSet<String>,

    /// Whether OAuth tokens are encrypted before persistence.
    pub encrypt_oauth_tokens: bool,
}

impl Default for AccountConfig {
    fn default() -> Self {
        Self {
            linking_enabled: true,
            disable_implicit_linking: true,
            require_local_email_verified: true,
            allow_different_emails: false,
            allow_unlinking_all: false,
            update_account_on_sign_in: true,
            update_user_info_on_link: false,
            trusted_providers: HashSet::new(),
            encrypt_oauth_tokens: true,
        }
    }
}
