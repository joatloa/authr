mod helpers;

use std::sync::Arc;

use actix_web::{App, test, web};
use authr_core::context::AuthrContext;
use authr_http::router;
use criterion::{Criterion, criterion_group, criterion_main};
use tokio::runtime::Runtime;

use helpers::{config, database, fixtures};

fn middleware_benchmarks(c: &mut Criterion) {
    let runtime = Runtime::new().unwrap();
    let mut config = config::config();
    config.security.rate_limit.enabled = false;
    let database = Arc::new(database::database());
    let context = runtime
        .block_on(AuthrContext::new(database, config))
        .expect("benchmark Authr context should initialize");

    let session = runtime.block_on(async {
        let user = context.store().create_user(fixtures::user()).await.unwrap();
        context
            .store()
            .create_session(fixtures::session(user.id), context.session_lifetime(true))
            .await
            .unwrap()
    });

    let app = runtime.block_on(async {
        let router = web::Data::new(router::create_router(context));
        test::init_service(
            App::new()
                .app_data(router)
                .default_service(web::route().to(uniroute::adapters::actix_adapter::handler)),
        )
        .await
    });

    c.bench_function("middleware/without_session", |b| {
        b.to_async(&runtime).iter(|| async {
            let req = test::TestRequest::get()
                .uri("/api/auth/list-sessions")
                .to_request();
            test::call_service(&app, req).await;
        });
    });

    c.bench_function("middleware/with_session", |b| {
        b.to_async(&runtime).iter(|| async {
            let req = test::TestRequest::get()
                .uri("/api/auth/list-sessions")
                .insert_header(("Cookie", format!("authr_session={}", session.token)))
                .to_request();
            test::call_service(&app, req).await;
        });
    });
}

criterion_group!(benches, middleware_benchmarks);
criterion_main!(benches);
