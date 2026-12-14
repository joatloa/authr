mod change_email;
mod send_verification_email;
mod verify_email;

pub use change_email::*;
pub use send_verification_email::*;
pub use verify_email::*;

pub const EMAIL_CHANGE_CONFIRMATION: &str = "change-email-confirmation";
pub const EMAIL_CHANGE_VERIFICATION: &str = "change-email-verification";
pub const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";
