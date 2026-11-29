use authr_database::redb::RedbDatabase;

/// Creates a fresh in-memory database for a benchmark run.
pub fn database() -> RedbDatabase {
    RedbDatabase::new().expect("Failed to initialize benchmark database")
}
