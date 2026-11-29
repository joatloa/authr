#![allow(unused)]

use chrono::{Duration, Utc};
use uuid::Uuid;

use authr_common::types::{Account, Session, User, Verification};

// -------------------- User --------------------

pub fn user() -> User {
    User::new(
        "Test User".to_string(),
        format!("{}@example.com", Uuid::new_v4()),
        false,
        Some("https://example.com/avatar.png".to_string()),
    )
}

// -------------------- Session --------------------

pub fn session(user_id: Uuid) -> Session {
    let mut session = Session::new(
        user_id,
        Some("127.0.0.1".to_string()),
        Some("Authr Test Agent".to_string()),
    );

    session.expires_at = Utc::now() + Duration::days(7);

    session
}

// -------------------- Account --------------------

pub fn account(user_id: Uuid) -> Account {
    Account::new_social(
        user_id,
        "google".to_string(),
        Uuid::new_v4().to_string(),
        Some("access-token".to_string()),
        Some("refresh-token".to_string()),
        Some(Utc::now() + Duration::hours(1)),
        Some(Utc::now() + Duration::days(30)),
        Some("openid profile email".to_string()),
        Some("id-token".to_string()),
    )
}

// -------------------- Verification --------------------

pub fn verification() -> Verification {
    Verification::new(
        format!("{}@example.com", Uuid::new_v4()),
        "verification-value".to_string(),
        Utc::now() + Duration::hours(1),
    )
}
