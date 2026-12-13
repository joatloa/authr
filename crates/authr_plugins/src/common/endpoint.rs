#[macro_export]
macro_rules! endpoint {
    ($handler:ident) => {
        paste::paste! {
            Endpoint::handler_with_utoipa::<
                [<__path_ $handler>],
                _, _, _
            >($handler::<P>)
        }
    };
}

#[macro_export]
macro_rules! protected_endpoint {
    ($handler:ident) => {
        endpoint!($handler).middleware(crate::auth::middleware::require_session::<P>)
    };
}
