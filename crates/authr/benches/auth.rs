mod helpers;

use std::sync::Arc;

use actix_web::{App, http::header, test, web};
use authr_common::types::Account;
use authr_core::context::AuthrContext;
use authr_http::router;
use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::json;
use tokio::runtime::Runtime;
use uuid::Uuid;

use helpers::{config, database, fixtures};

const SIGN_IN_USER_COUNT: usize = 128;
const BENCH_PASSWORD: &str = "benchmark-password";
const AUTH_HOST: &str = "auth.example.com";
const AUTH_ORIGIN: &str = "https://auth.example.com";

fn auth_benchmarks(c: &mut Criterion) {
    let runtime = Runtime::new().unwrap();
    let mut config = config::config();
    config.security.rate_limit.enabled = false;
    let database = Arc::new(database::database());
    let context = runtime
        .block_on(AuthrContext::new(database, config))
        .expect("benchmark Authr context should initialize");

    // Prepare sign-in users outside the measured benchmarks.
    let (users, password) = runtime.block_on(async {
        let password = BENCH_PASSWORD.to_owned();
        let password_hash = context.hash_password(password.clone()).await.unwrap();
        let mut users = Vec::with_capacity(SIGN_IN_USER_COUNT);

        for _ in 0..SIGN_IN_USER_COUNT {
            let user = context.store().create_user(fixtures::user()).await.unwrap();
            context
                .store()
                .create_account(Account::new_credential(user.id, password_hash.clone()))
                .await
                .unwrap();
            users.push(user);
        }

        (users, password)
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

    // ----- Sign up
    c.bench_function("auth/sign_up", |b| {
        b.to_async(&runtime).iter(|| async {
            let req = test::TestRequest::post()
                .uri("/api/auth/sign-up")
                .insert_header((header::HOST, AUTH_HOST))
                .insert_header((header::ORIGIN, AUTH_ORIGIN))
                .set_json(json!({
                    "name": "Benchmark User",
                    "email": format!("{}@benchmark.local", Uuid::new_v4()),
                    "password": BENCH_PASSWORD,
                    "rememberMe": true
                }))
                .to_request();
            let response = test::call_service(&app, req).await;
            assert!(
                response.status().is_success(),
                "Sign-up failed with status: {}",
                response.status()
            );
        });
    });

    // ----- Email sign-in
    let mut user_index = 0usize;
    c.bench_function("auth/sign_in_email", |b| {
        b.to_async(&runtime).iter(|| {
            let user = &users[user_index % users.len()];
            user_index += 1;
            async {
                let req = test::TestRequest::post()
                    .uri("/api/auth/sign-in/email")
                    .insert_header((header::HOST, AUTH_HOST))
                    .insert_header((header::ORIGIN, AUTH_ORIGIN))
                    .set_json(json!({
                        "email": user.email,
                        "password": password,
                        "rememberMe": true
                    }))
                    .to_request();
                let response = test::call_service(&app, req).await;
                assert!(
                    response.status().is_success(),
                    "Sign-in failed with status: {}",
                    response.status()
                );
            }
        });
    });
}

criterion_group!(benches, auth_benchmarks);
criterion_main!(benches);
