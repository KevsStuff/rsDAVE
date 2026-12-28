#![allow(unused_macros)]

#[cfg(feature = "log")]
pub type NativeLogSink = std::sync::Arc<dyn Fn(u8, &'static str, u32, &str) + Send + Sync>;

#[cfg(feature = "log")]
static NATIVE_MIN: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(4);

#[cfg(feature = "log")]
fn severity(level: log::Level) -> u8 {
    match level {
        log::Level::Error => 3,
        log::Level::Warn => 2,
        log::Level::Info => 1,
        log::Level::Debug | log::Level::Trace => 0,
    }
}

#[cfg(feature = "log")]
pub(crate) fn target(module: &'static str) -> &'static str {
    if module.starts_with("rsdave::receiver::") {
        "rsdave::receiver"
    } else if module.starts_with("rsdave::session::") && module != "rsdave::session::rules" {
        "rsdave::session"
    } else {
        module
    }
}

#[cfg(feature = "log")]
fn native_sink() -> &'static std::sync::RwLock<Option<NativeLogSink>> {
    static SINK: std::sync::OnceLock<std::sync::RwLock<Option<NativeLogSink>>> =
        std::sync::OnceLock::new();
    SINK.get_or_init(|| std::sync::RwLock::new(None))
}

/// Install a libdave-style log sink independently of the Rust `log` facade.
#[cfg(feature = "log")]
pub fn set_native_log_sink(sink: Option<NativeLogSink>) {
    set_native_log_sink_with_minimum(sink, 0);
}

/// Select a libdave severity threshold before building native log messages.
#[cfg(feature = "log")]
pub fn set_native_log_sink_with_minimum(sink: Option<NativeLogSink>, minimum: u8) {
    let threshold = if sink.is_some() { minimum } else { 4 };
    let mut current = native_sink()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let previous = std::mem::replace(&mut *current, sink);
    NATIVE_MIN.store(threshold, std::sync::atomic::Ordering::Release);
    drop(current);
    drop(previous);
}

#[cfg(feature = "log")]
fn logger_enabled(level: log::Level, target: &'static str) -> bool {
    level <= log::STATIC_MAX_LEVEL
        && level <= log::max_level()
        && log::logger().enabled(&log::Metadata::builder().level(level).target(target).build())
}

#[cfg(feature = "log")]
fn deliver(
    level: log::Level,
    target: &'static str,
    file: &'static str,
    line: u32,
    args: std::fmt::Arguments<'_>,
    captured: Option<&str>,
) {
    if logger_enabled(level, target) {
        log::logger().log(
            &log::Record::builder()
                .args(args)
                .level(level)
                .target(target)
                .module_path_static(Some(target))
                .file_static(Some(file))
                .line(Some(line))
                .build(),
        );
    }
    if severity(level) >= NATIVE_MIN.load(std::sync::atomic::Ordering::Acquire) {
        let sink = native_sink()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sink) = sink {
            if let Some(text) = captured.or(args.as_str()) {
                sink(severity(level), file, line, text);
            } else {
                sink(severity(level), file, line, &args.to_string());
            }
        }
    }
}

#[cfg(feature = "log")]
pub(crate) struct Hex<'a>(pub &'a [u8], pub &'a [u8]);

#[cfg(feature = "log")]
impl std::fmt::Display for Hex<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const HEX: &[u8] = b"0123456789abcdef";
        let mut buffer = [0; 256];
        for part in [self.0, self.1] {
            for chunk in part.chunks(buffer.len() / 2) {
                for (pair, byte) in buffer.as_chunks_mut::<2>().0.iter_mut().zip(chunk) {
                    pair[0] = HEX[(byte >> 4) as usize];
                    pair[1] = HEX[(byte & 15) as usize];
                }
                formatter.write_str(
                    std::str::from_utf8(&buffer[..chunk.len() * 2]).map_err(|_| std::fmt::Error)?,
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "log")]
struct Event {
    level: log::Level,
    target: &'static str,
    file: &'static str,
    line: u32,
    text: String,
}

#[cfg(feature = "log")]
struct Capture {
    events: Vec<Event>,
    enabled: [[bool; 5]; TARGETS.len()],
}

#[cfg(feature = "log")]
const TARGETS: [&str; 6] = [
    "rsdave::receiver",
    "rsdave::wire",
    "rsdave::sender",
    "rsdave::codec",
    "rsdave::session",
    "rsdave::session::rules",
];

#[cfg(feature = "log")]
thread_local! {
    static CAPTURES: std::cell::RefCell<Vec<Capture>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(feature = "log")]
fn target_index(target: &str) -> Option<usize> {
    TARGETS.iter().position(|candidate| *candidate == target)
}

#[cfg(feature = "log")]
pub(crate) fn enabled(level: log::Level, target: &'static str) -> bool {
    if let Some(cached) = CAPTURES.with(|captures| {
        captures.borrow().last().and_then(|capture| {
            target_index(target).map(|idx| capture.enabled[idx][level as usize - 1])
        })
    }) {
        return cached;
    }
    severity(level) >= NATIVE_MIN.load(std::sync::atomic::Ordering::Acquire)
        || logger_enabled(level, target)
}

#[cfg(feature = "log")]
pub(crate) fn emit(
    level: log::Level,
    target: &'static str,
    file: &'static str,
    line: u32,
    args: std::fmt::Arguments<'_>,
) {
    let mut args = Some(args);
    let captured = CAPTURES.with(|captures| {
        let mut captures = captures.borrow_mut();
        if let Some(capture) = captures.last_mut() {
            capture.events.push(Event {
                level,
                target,
                file,
                line,
                text: args.take().unwrap().to_string(),
            });
            true
        } else {
            false
        }
    });
    if !captured {
        deliver(level, target, file, line, args.unwrap(), None);
    }
}

#[cfg(feature = "log")]
pub(crate) fn defer<T>(operation: impl FnOnce() -> T) -> T {
    let mut enabled = [[false; 5]; TARGETS.len()];
    // The facade is commonly disabled. The independent native severity mask
    // then applies to every target, without 30 host logger queries per frame.
    if log::max_level() == log::LevelFilter::Off {
        let min = NATIVE_MIN.load(std::sync::atomic::Ordering::Acquire);
        enabled.fill([min <= 3, min <= 2, min <= 1, min == 0, min == 0]);
    } else if let Some(parent) =
        CAPTURES.with(|captures| captures.borrow().last().map(|c| c.enabled))
    {
        enabled = parent;
    } else {
        for (idx, target) in TARGETS.into_iter().enumerate() {
            for level in [
                log::Level::Error,
                log::Level::Warn,
                log::Level::Info,
                log::Level::Debug,
                log::Level::Trace,
            ] {
                enabled[idx][level as usize - 1] = self::enabled(level, target);
            }
        }
    }
    CAPTURES.with(|captures| {
        captures.borrow_mut().push(Capture {
            events: Vec::new(),
            enabled,
        })
    });
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            if self.0 {
                CAPTURES.with(|captures| {
                    captures.borrow_mut().pop();
                });
            }
        }
    }
    let mut guard = Guard(true);
    let result = operation();
    let events = CAPTURES.with(|captures| captures.borrow_mut().pop().unwrap().events);
    guard.0 = false;
    let mut events = Some(events);
    CAPTURES.with(|captures| {
        if let Some(parent) = captures.borrow_mut().last_mut() {
            parent.events.extend(events.take().unwrap());
        }
    });
    if let Some(events) = events {
        for event in events {
            deliver(
                event.level,
                event.target,
                event.file,
                event.line,
                format_args!("{}", event.text),
                Some(&event.text),
            );
        }
    }
    result
}

#[cfg(not(feature = "log"))]
pub(crate) fn defer<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

macro_rules! dave_trace {
    ($($arg:tt)*) => {{
        #[cfg(feature = "log")]
        if crate::log::enabled(::log::Level::Trace, crate::log::target(module_path!())) {
            crate::log::emit(::log::Level::Trace, crate::log::target(module_path!()), file!(), line!(), format_args!($($arg)*));
        }
        #[cfg(not(feature = "log"))]
        if false { let _ = format_args!($($arg)*); }
    }};
}

macro_rules! dave_info {
    ($($arg:tt)*) => {{
        #[cfg(feature = "log")]
        if crate::log::enabled(::log::Level::Info, crate::log::target(module_path!())) {
            crate::log::emit(::log::Level::Info, crate::log::target(module_path!()), file!(), line!(), format_args!($($arg)*));
        }
        #[cfg(not(feature = "log"))]
        if false { let _ = format_args!($($arg)*); }
    }};
}

macro_rules! dave_warn {
    ($($arg:tt)*) => {{
        #[cfg(feature = "log")]
        if crate::log::enabled(::log::Level::Warn, crate::log::target(module_path!())) {
            crate::log::emit(::log::Level::Warn, crate::log::target(module_path!()), file!(), line!(), format_args!($($arg)*));
        }
        #[cfg(not(feature = "log"))]
        if false { let _ = format_args!($($arg)*); }
    }};
}

macro_rules! dave_error {
    ($($arg:tt)*) => {{
        #[cfg(feature = "log")]
        if crate::log::enabled(::log::Level::Error, crate::log::target(module_path!())) {
            crate::log::emit(::log::Level::Error, crate::log::target(module_path!()), file!(), line!(), format_args!($($arg)*));
        }
        #[cfg(not(feature = "log"))]
        if false { let _ = format_args!($($arg)*); }
    }};
}

#[cfg(all(test, feature = "log"))]
#[path = "../tests/unit/log.rs"]
mod tests;
