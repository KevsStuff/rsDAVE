#![cfg(feature = "log")]

use log::{LevelFilter, Log, Metadata, Record};
use rsdave::{Codec, MediaType, Sender};
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

struct Logger;
static LOGGER: Logger = Logger;
static SENDER: OnceLock<Sender> = OnceLock::new();
static RECORDS: AtomicUsize = AtomicUsize::new(0);
static NESTED: AtomicUsize = AtomicUsize::new(0);

impl Log for Logger {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &Record<'_>) {
        let message = record.args().to_string();
        if message.starts_with("H26X frame is too small") {
            SENDER.get().unwrap().encrypt_opus(b"nested").unwrap();
            NESTED.fetch_add(1, Ordering::SeqCst);
        }
        if message.starts_with("Encrypted audio:")
            || message.starts_with("Key ratchet re-installed")
        {
            SENDER.get().unwrap().stats(MediaType::Audio).unwrap();
            RECORDS.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn flush(&self) {}
}

#[test]
fn sender_logging_allows_reentrant_stats() {
    let sender = Sender::new();
    sender.prepare([3; 16]).unwrap();
    sender.execute().unwrap();
    SENDER.set(sender.clone()).ok().unwrap();
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Info);
    sender.encrypt_video(Codec::H264, &[1]).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        sender.encrypt_opus(b"test").unwrap();
        sender.prepare([3; 16]).unwrap();
        sender.execute().unwrap();
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("sender logger deadlocked");
    assert_eq!(RECORDS.load(Ordering::SeqCst), 2);
    assert_eq!(NESTED.load(Ordering::SeqCst), 1);
}
