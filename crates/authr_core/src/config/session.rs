use chrono::Duration;

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Default session lifetime.
    pub expires_in: Duration,

    /// How often a session can be refreshed.
    pub update_age: Duration,

    /// Whether session refresh is disabled.
    pub disable_refresh: bool,

    /// Age at which a session is considered fresh.
    pub fresh_age: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            expires_in: Duration::days(7),
            update_age: Duration::days(1),
            disable_refresh: false,
            fresh_age: Duration::minutes(5),
        }
    }
}
