#[test]
fn stock_provider_conformance() {
    mls_rs_core::crypto::test_suite::verify_tests(
        &rsdave_test_provider::provider::BoringSslCryptoProvider::default(),
        true,
    );
}
