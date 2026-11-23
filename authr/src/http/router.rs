use actix_web::{
    middleware::from_fn,
    web::{self, ServiceConfig},
};

use crate::{
    database::store::AuthDatabase,
    http::{handlers, middleware::session::require_session},
};

pub fn config<D: AuthDatabase + 'static>(cfg: &mut ServiceConfig) {
    cfg
        // ----- Email/Password Flow
        .route("/sign-up", web::post().to(handlers::sign_up::<D>))
        .route(
            "/sign-in/email",
            web::post().to(handlers::sign_in_email::<D>),
        );

    // ----- OAuth2 Flow
    cfg.route(
        "/sign-in/social",
        web::post().to(handlers::sign_in_social::<D>),
    )
    .route(
        "/callback/{provider}",
        web::get().to(handlers::callback::<D>),
    );

    // ----- Sign Out
    cfg.route("/sign-out", web::post().to(handlers::sign_out::<D>));

    // ----- Other
    cfg.route(
        "/request-password-reset",
        web::post().to(handlers::request_password_reset::<D>),
    )
    .route(
        "/reset-password/{token}",
        web::get().to(handlers::reset_password_callback::<D>),
    )
    .route(
        "/reset-password",
        web::post().to(handlers::reset_password::<D>),
    )
    .route("/get-session", web::get().to(handlers::get_session::<D>))
    // Protected
    .service(
        web::scope("")
            .wrap(from_fn(require_session::<D, _>))
            .route(
                "/verify-password",
                web::post().to(handlers::verify_password::<D>),
            )
            .route("/update-user", web::post().to(handlers::update_user::<D>))
            .route(
                "/change-password",
                web::post().to(handlers::change_password::<D>),
            )
            .route("/set-password", web::post().to(handlers::set_password::<D>))
            .route("/delete-user", web::post().to(handlers::delete_user::<D>))
            .route(
                "/list-accounts",
                web::get().to(handlers::list_accounts::<D>),
            )
            .route(
                "/unlink-account",
                web::post().to(handlers::unlink_account::<D>),
            )
            .route(
                "/get-access-token",
                web::post().to(handlers::get_access_token::<D>),
            )
            .route(
                "/refresh-token",
                web::post().to(handlers::refresh_token::<D>),
            )
            .route("/account-info", web::get().to(handlers::account_info::<D>))
            .route(
                "/list-sessions",
                web::get().to(handlers::list_sessions::<D>),
            )
            .route(
                "/revoke-session",
                web::post().to(handlers::revoke_session::<D>),
            )
            .route(
                "/revoke-sessions",
                web::post().to(handlers::revoke_sessions::<D>),
            )
            .route(
                "/revoke-other-sessions",
                web::post().to(handlers::revoke_other_sessions::<D>),
            ),
    );
}
