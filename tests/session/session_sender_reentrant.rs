#![cfg(feature = "log")]
use log::{LevelFilter, Log, Metadata, Record};
use rsdave::{Error, MediaKeyRatchet, Sender, session::Session};
use std::{
    collections::BTreeSet,
    sync::OnceLock,
    time::{Duration, Instant},
};
use tls_codec::{Serialize, VLBytes};
#[path = "../support/mls.rs"]
mod mls;
struct Logger;
static LOGGER: Logger = Logger;
static SENDER: OnceLock<Sender> = OnceLock::new();
impl Log for Logger {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &Record<'_>) {
        if record
            .args()
            .to_string()
            .starts_with("Key ratchet re-installed")
        {
            let sender = SENDER.get().unwrap().clone();
            std::thread::spawn(move || {
                assert_eq!(sender.encrypt_opus(b"blocked"), Err(Error::TransitionBusy));
                assert_eq!(
                    sender.set_key_ratchet(Some(MediaKeyRatchet::new([9; 16]))),
                    Err(Error::TransitionBusy)
                );
                assert_eq!(sender.reset(), Err(Error::TransitionBusy));
                assert_eq!(sender.set_passthrough(true), Err(Error::TransitionBusy));
                assert_eq!(sender.execute(), Err(Error::TransitionBusy));
                assert_eq!(sender.encrypt_opus(b"blocked"), Err(Error::TransitionBusy));
            })
            .join()
            .unwrap();
        }
    }
    fn flush(&self) {}
}
#[test]
fn session_execution_blocks_reentrant_sender_key_change() {
    let authority = mls::Authority::new(123);
    let mut a = Session::new(123, 11).unwrap();
    let mut b = Session::new(123, 22).unwrap();
    a.set_external_sender(&authority.package()).unwrap();
    b.set_external_sender(&authority.package()).unwrap();
    let proposal = authority.add(0, &b.key_package().unwrap());
    let mut envelope = vec![0];
    envelope.extend(VLBytes::new(proposal).tls_serialize_detached().unwrap());
    let known = BTreeSet::from([11, 22]);
    let candidate = a.process_proposals(&envelope, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    a.prepare_media(1, Instant::now(), Duration::ZERO).unwrap();
    let sender = a.media_sender();
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new(a.media_secret(11).unwrap())))
        .unwrap();
    SENDER.set(sender).ok().unwrap();
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Info);
    a.execute_media(1).unwrap();
    let frame = a.encrypt_opus(b"correct key").unwrap();
    let mut receiver = rsdave::Receiver::new();
    let now = Instant::now();
    receiver
        .install(a.media_secret(11).unwrap(), now, Duration::ZERO)
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&frame, now).unwrap(), b"correct key");
}
