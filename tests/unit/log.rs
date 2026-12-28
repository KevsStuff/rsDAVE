use super::Hex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Logger(AtomicBool);
static LOGGER: Logger = Logger(AtomicBool::new(false));

#[test]
fn hex_display_matches_lowercase_formatting_for_split_slices() {
    let bytes: Vec<_> = (0..=255).collect();
    let expected: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    for split in [0, 1, 127, 255, 256] {
        assert_eq!(Hex(&bytes[..split], &bytes[split..]).to_string(), expected);
    }
    assert_eq!(Hex(&[], &[]).to_string(), "");
}

impl log::Log for Logger {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn log(&self, _: &log::Record<'_>) {}
    fn flush(&self) {}
}

#[test]
fn disabled_logger_does_not_evaluate_macro_arguments() {
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    let evaluated = AtomicUsize::new(0);
    for enabled in [false, true] {
        LOGGER.0.store(enabled, Ordering::SeqCst);
        dave_trace!("{}", evaluated.fetch_add(1, Ordering::SeqCst));
        dave_info!("{}", evaluated.fetch_add(1, Ordering::SeqCst));
        dave_warn!("{}", evaluated.fetch_add(1, Ordering::SeqCst));
        dave_error!("{}", evaluated.fetch_add(1, Ordering::SeqCst));
        assert_eq!(
            evaluated.load(Ordering::SeqCst),
            if enabled { 4 } else { 0 }
        );
    }
    LOGGER.0.store(false, Ordering::SeqCst);
}
