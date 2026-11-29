use authr_core::config::AuthrConfig;

pub const BENCH_SECRET: &str = "authr-benchmark-secret-that-is-long-enough-for-testing";

pub fn config() -> AuthrConfig {
    AuthrConfig::new("Authr Benchmarks", "https://auth.example.com", BENCH_SECRET)
}
