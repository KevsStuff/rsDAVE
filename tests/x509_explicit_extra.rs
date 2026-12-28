use rsdave::session::Session;
use serde_json::json;

#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;

struct Case {
    name: &'static str,
    root: &'static [u8],
    leaf: &'static [u8],
    parameters: &'static [u8],
    no_cofactor: &'static [u8],
}

fn cases() -> [Case; 5] {
    macro_rules! case {
        ($name:literal) => {
            Case {
                name: $name,
                root: include_bytes!(concat!("vectors/x509_explicit_", $name, "_root.der")),
                leaf: include_bytes!(concat!("vectors/x509_explicit_", $name, "_leaf.der")),
                parameters: include_bytes!(concat!(
                    "../dependencies/boringssl/src/ec_parameters/",
                    $name,
                    ".der"
                )),
                no_cofactor: include_bytes!(concat!(
                    "vectors/x509_explicit_",
                    $name,
                    "_no_cofactor.der"
                )),
            }
        };
    }
    [
        case!("secp256k1"),
        case!("brainpoolP256r1"),
        case!("brainpoolP256t1"),
        case!("brainpoolP384r1"),
        case!("brainpoolP384t1"),
    ]
}

fn corrupt_order(case: &Case) -> Vec<u8> {
    let mut root = case.root.to_vec();
    let parameter_start = root
        .windows(case.parameters.len())
        .position(|value| value == case.parameters)
        .unwrap();
    root[parameter_start + case.parameters.len() - 5] ^= 1;
    root
}

fn with_cofactor(case: &Case, cofactor: u8) -> Vec<u8> {
    let mut root = case.root.to_vec();
    let parameter_start = root
        .windows(case.parameters.len())
        .position(|value| value == case.parameters)
        .unwrap();
    root[parameter_start + case.parameters.len() - 1] = cofactor;
    root
}

fn corrupt_generator(case: &Case) -> Vec<u8> {
    let mut root = case.root.to_vec();
    let parameter_start = root
        .windows(case.parameters.len())
        .position(|value| value == case.parameters)
        .unwrap();
    let point_bytes = if case.parameters.len() == 227 { 65 } else { 97 };
    let generator_start = case
        .parameters
        .windows(3)
        .position(|value| value == [4, point_bytes, 4])
        .unwrap();
    root[parameter_start + generator_start + 3] ^= 1;
    root
}

#[test]
fn explicit_named_groups_validate_signatures_and_reject_modified_parameters() {
    for case in cases() {
        assert!(
            rsdave_boringssl::validate_x509_chain(&[case.leaf, case.root]).is_ok(),
            "{}",
            case.name
        );
        assert!(
            rsdave_boringssl::validate_x509_chain(&[case.leaf, case.no_cofactor]).is_ok(),
            "{} without cofactor",
            case.name
        );
        let mut bad_without_cofactor = case.no_cofactor.to_vec();
        let order_tail = &case.parameters[case.parameters.len() - 10..case.parameters.len() - 3];
        let offset = bad_without_cofactor
            .windows(order_tail.len())
            .position(|value| value == order_tail)
            .unwrap();
        bad_without_cofactor[offset] ^= 1;
        assert!(
            rsdave_boringssl::validate_x509_chain(&[case.leaf, bad_without_cofactor.as_slice()])
                .is_err(),
            "{} without cofactor, modified order",
            case.name
        );
        for cofactor in [0, 2, 127] {
            let root = with_cofactor(&case, cofactor);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[case.leaf, root.as_slice()]).is_ok(),
                "{} cofactor {cofactor}",
                case.name
            );
        }
        let bad_root = corrupt_order(&case);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[case.leaf, bad_root.as_slice()]).is_err(),
            "{}",
            case.name
        );
        let bad_generator = corrupt_generator(&case);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[case.leaf, bad_generator.as_slice()]).is_err(),
            "{} generator",
            case.name
        );
        let mut bad_signature = case.leaf.to_vec();
        *bad_signature.last_mut().unwrap() ^= 1;
        assert!(
            rsdave_boringssl::validate_x509_chain(&[bad_signature.as_slice(), case.root]).is_err(),
            "{}",
            case.name
        );
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn explicit_named_groups_match_native_acceptance() {
    use mls_rs_core::identity::CertificateChain;

    for case in cases() {
        let mut native = bridge::Bridge::new("reference");
        native.call(json!({"op":"authority","group":123}));
        native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
        let authority = mls::Authority::new(123);
        let mut rust = Session::new(123, 11).unwrap();
        let mut bad_signature = case.leaf.to_vec();
        *bad_signature.last_mut().unwrap() ^= 1;
        for (leaf, root, accepted) in [
            (case.leaf.to_vec(), case.root.to_vec(), true),
            (case.leaf.to_vec(), case.no_cofactor.to_vec(), true),
            (case.leaf.to_vec(), with_cofactor(&case, 0), true),
            (case.leaf.to_vec(), with_cofactor(&case, 2), true),
            (case.leaf.to_vec(), with_cofactor(&case, 127), true),
            (case.leaf.to_vec(), corrupt_order(&case), false),
            (bad_signature, case.root.to_vec(), false),
        ] {
            let credential = CertificateChain::from(vec![leaf, root]).into_credential();
            let external = mls::external(&authority.public, &credential);
            let local = rust.set_external_sender(&external).is_ok();
            let remote = native
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                == true;
            assert_eq!((local, remote), (accepted, accepted), "{}", case.name);
        }
    }
}
