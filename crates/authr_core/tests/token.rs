use authr_core::crypto::generate_random_token;

mod generation {
    use super::*;

    #[test]
    fn has_expected_format() {
        let token = generate_random_token();

        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|character| character.is_ascii_hexdigit()));
    }
}
