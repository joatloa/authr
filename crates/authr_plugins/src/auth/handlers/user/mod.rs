mod delete_user;
mod delete_user_callback;
mod update_user;

pub use delete_user::*;
pub use delete_user_callback::*;
pub use update_user::*;

pub const VERIFICATION_PREFIX_DELETE_USER: &str = "delete-user:";
