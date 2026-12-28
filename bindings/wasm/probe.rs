//! Executable build probe: two rsdave sessions join and exchange encrypted Opus.
use rsdave::{session::Session, TRANSITION_GRACE};
use rsdave_boringssl::P256;
use std::collections::BTreeSet;

fn vector(bytes: &[u8]) -> Vec<u8> {
    let n = bytes.len();
    assert!(n < 16_384);
    let mut out = if n < 64 {
        vec![n as u8]
    } else {
        ((n as u16) | 0x4000).to_be_bytes().to_vec()
    };
    out.extend_from_slice(bytes);
    out
}

fn main() {
    let mut scalar = [0u8; 32];
    scalar[31] = 1;
    let authority = P256::from_secret(&scalar).unwrap();
    let mut external = vector(&authority.public().unwrap());
    external.extend_from_slice(&[0, 1, 4, 0, 1, 1, 0]);
    let mut a = Session::new(123, 11).unwrap();
    let mut b = Session::new(123, 22).unwrap();
    a.set_external_sender(&external).unwrap();
    b.set_external_sender(&external).unwrap();

    let package = b.key_package().unwrap();
    let mut framed = vector(&123u64.to_be_bytes());
    framed.extend_from_slice(&0u64.to_be_bytes());
    framed.push(2);
    framed.extend_from_slice(&0u32.to_be_bytes());
    framed.push(0);
    framed.push(2);
    framed.extend_from_slice(&[0, 1]);
    framed.extend_from_slice(&package);
    let mut tbs = vec![0, 1, 0, 1];
    tbs.extend_from_slice(&framed);
    let mut content = vector(b"MLS 1.0 FramedContentTBS");
    content.extend_from_slice(&vector(&tbs));
    let signature = authority.sign(&content).unwrap();
    let mut message = vec![0, 1, 0, 1];
    message.extend_from_slice(&framed);
    message.extend_from_slice(&vector(&signature));
    let mut envelope = vec![0];
    envelope.extend_from_slice(&vector(&message));

    let known = BTreeSet::from([11, 22]);
    let bundle = a.process_proposals(&envelope, &known).unwrap().unwrap();
    a.process_commit(&bundle.commit, &known).unwrap();
    b.process_welcome(&bundle.welcome.unwrap(), &known).unwrap();
    assert_eq!(a.epoch_authenticator().unwrap(), b.epoch_authenticator().unwrap());
    a.prepare_media_now(1, TRANSITION_GRACE).unwrap();
    b.prepare_media_now(1, TRANSITION_GRACE).unwrap();
    a.execute_media(1).unwrap();
    b.execute_media(1).unwrap();
    let frame = a.encrypt_opus(b"wasm opus").unwrap();
    assert_eq!(b.decrypt_opus_now(11, &frame).unwrap(), b"wasm opus");
    println!("WASM rsdave MLS join and encrypted Opus round trip passed");
}
