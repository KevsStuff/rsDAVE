#![no_main]
use libfuzzer_sys::fuzz_target;
use rsdave_boringssl::validate_x509_chain;

fuzz_target!(|data: &[u8]| {
    let _ = validate_x509_chain(&[data]);
    let root = include_bytes!("../../vectors/x509_root.der");
    let _ = validate_x509_chain(&[data, root.as_slice()]);
});
