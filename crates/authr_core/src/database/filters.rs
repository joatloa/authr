// ----- User Filters

#[derive(Debug, Clone, Copy)]
pub enum UserLookupFilter<'a> {
    Id(&'a str),
    Email(&'a str),
}

#[derive(Debug, Clone, Copy)]
pub enum UserDeleteFilter<'a> {
    Id(&'a str),
    Email(&'a str),
}

// ----- Session Filters

/// Filters used to find a single session.
#[derive(Debug, Clone, Copy)]
pub enum SessionLookup<'a> {
    TokenHash(&'a str),
}

/// Filters used to find multiple sessions.
#[derive(Debug, Clone, Copy)]
pub enum SessionListFilter<'a> {
    UserId(&'a str),
    UserIdExcept {
        user_id: &'a str,
        session_id: &'a str,
    },
}

/// Filters used to delete sessions.
#[derive(Debug, Clone, Copy)]
pub enum SessionDeleteFilter<'a> {
    TokenHash(&'a str),
    UserId(&'a str),
    UserIdExcept {
        user_id: &'a str,
        session_id: &'a str,
    },
}

// ----- Account Filters

/// Filters used to find a single account.
#[derive(Debug, Clone, Copy)]
pub enum AccountLookup<'a> {
    Id(&'a str),
    Provider {
        provider_id: &'a str,
        account_id: &'a str,
    },
}

/// Filters used to find multiple accounts.
#[derive(Debug, Clone, Copy)]
pub enum AccountListFilter<'a> {
    UserId(&'a str),
}

/// Filters used to delete accounts.
#[derive(Debug, Clone, Copy)]
pub enum AccountDeleteFilter<'a> {
    Id(&'a str),
    Provider {
        provider_id: &'a str,
        account_id: &'a str,
    },
    UserId(&'a str),
}

// ----- Verification Filters

/// Filters used to find a single verification.
#[derive(Debug, Clone, Copy)]
pub enum VerificationLookup<'a> {
    Id(&'a str),
    Identifier(&'a str),
}

/// Filters used to delete verifications.
#[derive(Debug, Clone, Copy)]
pub enum VerificationDeleteFilter<'a> {
    Id(&'a str),
    Identifier(&'a str),
}
