pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("debug,sqlx=off"))
        .with_test_writer()
        .with_target(false)
        .try_init();
}
