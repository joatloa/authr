/// Parses a whitespace-separated scope string into individual scopes.
///
/// Empty or whitespace-only strings produce an empty vector.
pub fn parse_scopes(scopes: &str) -> Vec<String> {
    scopes.split_whitespace().map(str::to_owned).collect()
}

/// Serializes scopes into a whitespace-separated string.
///
/// Returns `None` when the supplied collection is empty.
pub fn serialize_scopes(scopes: &[String]) -> Option<String> {
    if scopes.is_empty() {
        None
    } else {
        Some(scopes.join(" "))
    }
}
