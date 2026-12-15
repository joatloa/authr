#[macro_export]
macro_rules! endpoint {
    ($handler:ident $(, middlewares: [$($middleware:path),* $(,)?])? $(,)?) => {
        paste::paste! {
            Endpoint::handler_with_utoipa::<
                [<__path_ $handler>],
                _, _, _
            >($handler::<P>)
            $(
                $(.middleware($middleware))*
            )?
        }
    };
}

#[macro_export]
macro_rules! protected_endpoint {
    ($handler:ident $(, middlewares: [$($middleware:path),* $(,)?])? $(,)?) => {
        endpoint!(
            $handler,
            middlewares: [
                $($($middleware,)*)?
                crate::auth::middleware::require_session::<P>
            ]
        )
    };
}
