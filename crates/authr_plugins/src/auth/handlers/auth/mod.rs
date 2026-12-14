mod callback;
mod sign_in_email;
mod sign_in_social;
mod sign_out;
mod sign_up_email;

pub use callback::*;
pub use sign_in_email::*;
pub use sign_in_social::*;
pub use sign_out::*;
pub use sign_up_email::*;

const VERIFICATION_PREFIX_EMAIL: &str = "email-verification:";
const VERIFICATION_PREFIX_OAUTH: &str = "oauth:";
