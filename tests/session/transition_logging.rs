#![cfg(feature = "log")]

use log::{LevelFilter, Log, Metadata, Record};
use rsdave::{Receiver, session::Session};
use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "../support/mls.rs"]
mod mls;

struct ReentrantLogger;
static LOGGER: ReentrantLogger = ReentrantLogger;
static RECEIVER: OnceLock<Arc<Mutex<Receiver>>> = OnceLock::new();
static BLOCKED: AtomicBool = AtomicBool::new(false);
static RECORDS: AtomicUsize = AtomicUsize::new(0);

impl Log for ReentrantLogger {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &Record<'_>) {
        if record
            .args()
            .to_string()
            .starts_with("Transitioning to new key ratchet:")
            && let Some(receiver) = RECEIVER.get()
        {
            RECORDS.fetch_add(1, Ordering::SeqCst);
            if receiver.try_lock().is_err() {
                BLOCKED.store(true, Ordering::SeqCst);
            }
        }
    }
    fn flush(&self) {}
}

#[test]
fn preparation_emits_logs_after_releasing_all_receiver_locks() {
    let authority = mls::Authority::new(123);
    let mut a = Session::new(123, 11).unwrap();
    let mut b = Session::new(123, 22).unwrap();
    a.set_external_sender(&authority.package()).unwrap();
    b.set_external_sender(&authority.package()).unwrap();
    let proposal = authority.add(0, &b.key_package().unwrap());
    let mut envelope = vec![0];
    use tls_codec::{Serialize, VLBytes};
    envelope.extend(VLBytes::new(proposal).tls_serialize_detached().unwrap());
    let known = BTreeSet::from([11, 22]);
    let candidate = a.process_proposals(&envelope, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    let now = Instant::now();
    a.prepare_media(1, now, Duration::ZERO).unwrap();
    a.execute_media(1).unwrap();
    assert!(RECEIVER.set(a.receiver(22).unwrap()).is_ok());
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Info);
    a.prepare_media(2, now, Duration::ZERO).unwrap();
    assert!(RECORDS.load(Ordering::SeqCst) >= 2);
    assert!(!BLOCKED.load(Ordering::SeqCst));
}
