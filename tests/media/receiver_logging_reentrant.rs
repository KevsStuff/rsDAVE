#![cfg(feature = "log")]
use log::{LevelFilter, Log, Metadata, Record};
use rsdave::{Receiver, session::Session};
use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
#[path = "../support/mls.rs"]
mod mls;
static RECEIVER: OnceLock<Arc<Mutex<Receiver>>> = OnceLock::new();
static RECORDS: AtomicUsize = AtomicUsize::new(0);
struct Logger;
static LOGGER: Logger = Logger;
impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        if matches!(metadata.target(), "rsdave::receiver" | "rsdave::wire")
            && let Some(receiver) = RECEIVER.get()
        {
            assert!(
                receiver.try_lock().is_ok(),
                "logger enabled called under receiver lock"
            );
        }
        true
    }
    fn log(&self, record: &Record<'_>) {
        if matches!(record.target(), "rsdave::receiver" | "rsdave::wire")
            && let Some(receiver) = RECEIVER.get()
        {
            let _receiver = receiver.lock().unwrap();
            RECORDS.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn flush(&self) {}
}
#[test]
fn session_receiver_logging_allows_reentrant_receiver_access() {
    let authority = mls::Authority::new(123);
    let mut a = Session::new(123, 11).unwrap();
    let mut b = Session::new(123, 22).unwrap();
    a.set_external_sender(&authority.package()).unwrap();
    b.set_external_sender(&authority.package()).unwrap();
    let mut envelope = vec![0];
    envelope.extend(mls::vector(&authority.add(0, &b.key_package().unwrap())));
    let known = BTreeSet::from([11, 22]);
    let bundle = a.process_proposals(&envelope, &known).unwrap().unwrap();
    a.process_commit(&bundle.commit, &known).unwrap();
    b.process_welcome(bundle.welcome.as_ref().unwrap(), &known)
        .unwrap();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    let frames: Vec<_> = (0..5).map(|_| b.encrypt_opus(b"hello").unwrap()).collect();
    let videos: Vec<_> = (0..4)
        .map(|_| b.encrypt_video(rsdave::Codec::Vp9, b"video").unwrap())
        .collect();
    RECEIVER.set(a.receiver(22).unwrap()).ok().unwrap();
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Trace);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        assert_eq!(a.decrypt_opus(22, &frames[0], now).unwrap(), b"hello");
        assert_eq!(a.decrypt_opus_now(22, &frames[1]).unwrap(), b"hello");
        let mut output = Vec::new();
        a.decrypt_opus_into(22, &frames[2], Instant::now(), &mut output)
            .unwrap();
        assert_eq!(output, b"hello");
        a.decrypt_opus_into_now(22, &frames[3], &mut output)
            .unwrap();
        assert_eq!(output, b"hello");
        let handle = a.receiver(22).unwrap();
        assert_eq!(
            Receiver::with_locked(&handle, |receiver| receiver.decrypt_opus_now(&frames[4]))
                .unwrap()
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            a.decrypt_video(22, &videos[0], Instant::now()).unwrap(),
            b"video"
        );
        assert_eq!(a.decrypt_video_now(22, &videos[1]).unwrap(), b"video");
        a.decrypt_video_into(22, &videos[2], Instant::now(), &mut output)
            .unwrap();
        assert_eq!(output, b"video");
        a.decrypt_video_into_now(22, &videos[3], &mut output)
            .unwrap();
        assert_eq!(output, b"video");
        assert!(a.decrypt_video_now(22, &videos[3]).is_err());
        assert!(a.decrypt_video_now(22, &[0xfa, 0xfa]).is_err());
        a.transition_receiver_passthrough(22, true, Instant::now(), Duration::ZERO)
            .unwrap();
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("receiver logger deadlocked");
    assert!(RECORDS.load(Ordering::SeqCst) >= 3);
}
