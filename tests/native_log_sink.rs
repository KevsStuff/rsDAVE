#![cfg(feature = "log")]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

struct Logger;
static LOGGER: Logger = Logger;
static RECORDS: AtomicUsize = AtomicUsize::new(0);

impl log::Log for Logger {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, _: &log::Record<'_>) {
        RECORDS.fetch_add(1, Ordering::SeqCst);
    }
    fn flush(&self) {}
}

#[test]
fn native_sink_is_independent_and_can_unregister_reentrantly() {
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(log::LevelFilter::Off);
    let records = Arc::new(Mutex::new(Vec::new()));
    let observed = records.clone();
    rsdave::set_native_log_sink(Some(Arc::new(move |severity, _, _, message| {
        observed
            .lock()
            .unwrap()
            .push((severity, message.to_owned()));
        rsdave::set_native_log_sink(None);
    })));
    rsdave::session::Session::new(123, 11).unwrap();
    assert!(
        records
            .lock()
            .unwrap()
            .iter()
            .any(|(level, message)| *level == 1 && message == "Creating a new MLS session")
    );
    assert_eq!(RECORDS.load(Ordering::SeqCst), 0);

    let deferred = Arc::new(Mutex::new(Vec::new()));
    let observed = deferred.clone();
    rsdave::set_native_log_sink(Some(Arc::new(move |_, _, _, message| {
        observed.lock().unwrap().push(message.to_owned());
    })));
    rsdave::with_deferred_native_logs(|| {
        rsdave::session::Session::new(123, 11).unwrap();
        assert!(deferred.lock().unwrap().is_empty());
    });
    assert!(!deferred.lock().unwrap().is_empty());
    rsdave::set_native_log_sink(None);

    log::set_max_level(log::LevelFilter::Info);
    rsdave::session::Session::new(123, 11).unwrap();
    assert!(RECORDS.load(Ordering::SeqCst) > 0);

    struct ReenterOnDrop;
    impl Drop for ReenterOnDrop {
        fn drop(&mut self) {
            rsdave::set_native_log_sink(None);
        }
    }
    let captured = ReenterOnDrop;
    rsdave::set_native_log_sink(Some(Arc::new(move |_, _, _, _| {
        let _ = &captured;
    })));
    rsdave::set_native_log_sink(None);
}
