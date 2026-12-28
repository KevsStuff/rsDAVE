//! C ABI declared in the official libdave 1.3.0 dave.h.
//! Callers own opaque handles and must keep them alive through each call.
//! Input spans must be readable and output spans writable for the advertised sizes.
#![allow(non_snake_case)]

mod media;
mod session;

use std::{
    ffi::{CString, c_char, c_void},
    ptr,
};

#[unsafe(no_mangle)]
extern "C" fn daveMaxSupportedProtocolVersion() -> u16 {
    rsdave::PROTOCOL_VERSION
}

#[unsafe(no_mangle)]
unsafe extern "C" fn daveFree(ptr: *mut c_void) {
    unsafe { libc::free(ptr) }
}

// All handle types are created with Box::into_raw and have a matching destroy entry point.
unsafe fn destroy<T>(ptr: *mut T) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

unsafe fn output<T: Copy>(values: &[T], ptr: *mut *mut T, len: *mut usize) {
    unsafe {
        output_with(values.len(), ptr, len, |data| {
            ptr::copy_nonoverlapping(values.as_ptr(), data, values.len());
        });
    }
}

// `fill` must initialize all `count` elements before the allocation is published.
unsafe fn output_with<T>(
    count: usize,
    ptr: *mut *mut T,
    len: *mut usize,
    fill: impl FnOnce(*mut T),
) {
    if ptr.is_null() || len.is_null() {
        return;
    }
    unsafe {
        ptr.write(ptr::null_mut());
        len.write(0);
        let Ok(layout) = std::alloc::Layout::array::<T>(count) else {
            return;
        };
        if layout.size() == 0 {
            return;
        }
        let data = libc::malloc(layout.size()).cast::<T>();
        if !data.is_null() {
            fill(data);
            ptr.write(data);
            len.write(count);
        }
    }
}

type LogCallback = extern "C" fn(i32, *const c_char, i32, *const c_char);
type CppLogCallback = extern "C" fn(i32, *const c_char, i32, *const u8, usize, usize);

#[derive(Clone, Copy)]
enum LogSink {
    C(LogCallback),
    Cpp(CppLogCallback, usize),
}

impl LogSink {
    fn emit(self, severity: i32, file: &std::ffi::CStr, line: i32, message: &[u8]) {
        match self {
            Self::C(callback) => {
                let end = message
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(message.len());
                if let Ok(message) = CString::new(&message[..end]) {
                    callback(severity, file.as_ptr(), line, message.as_ptr());
                }
            }
            Self::Cpp(callback, context) => {
                callback(
                    severity,
                    file.as_ptr(),
                    line,
                    message.as_ptr(),
                    message.len(),
                    context,
                );
            }
        }
    }
}

static ABI_LOG_SINK: std::sync::Mutex<Option<(LogSink, u8)>> = std::sync::Mutex::new(None);

fn set_log_sink(sink: Option<LogSink>, minimum: u8) {
    let mut registration = ABI_LOG_SINK.lock().unwrap_or_else(|p| p.into_inner());
    *registration = sink.map(|sink| (sink, minimum));
    rsdave::set_native_log_sink_with_minimum(
        sink.map(|sink| -> rsdave::NativeLogSink {
            std::sync::Arc::new(move |severity, file, line, message| {
                if let Ok(file) = CString::new(file) {
                    sink.emit(severity.into(), &file, line as i32, message.as_bytes());
                }
            })
        }),
        minimum,
    );
}

#[unsafe(no_mangle)]
extern "C" fn daveSetLogSinkCallback(callback: Option<LogCallback>) {
    rsdaveSetLogSinkCallbackAtSeverity(callback, 0);
}

#[unsafe(no_mangle)]
extern "C" fn rsdaveSetLogSinkCallbackAtSeverity(callback: Option<LogCallback>, minimum: u8) {
    set_log_sink(callback.map(LogSink::C), minimum);
}

#[unsafe(no_mangle)]
extern "C" fn rsdaveSetCppLogSink(callback: Option<CppLogCallback>, context: usize) {
    set_log_sink(callback.map(|callback| LogSink::Cpp(callback, context)), 0);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveEmitCppLog(
    severity: i32,
    file: *const c_char,
    line: i32,
    message: *const u8,
    len: usize,
) -> bool {
    let registration = *ABI_LOG_SINK.lock().unwrap_or_else(|p| p.into_inner());
    let Some((sink, minimum)) = registration else {
        return false;
    };
    if severity >= i32::from(minimum)
        && let Some(message) = unsafe { input(message, len) }
        && !file.is_null()
    {
        sink.emit(
            severity,
            unsafe { std::ffi::CStr::from_ptr(file) },
            line,
            message,
        );
    }
    true
}
