#![allow(unsafe_code)]

use std::{borrow::Cow, ffi::c_void, os::raw::c_char, ptr};

const UTF8: u32 = 0x0800_0100;
const COMPOSE: isize = 2;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithBytes(
        allocator: *const c_void,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        external: u8,
    ) -> *const c_void;
    fn CFStringCreateMutableCopy(
        allocator: *const c_void,
        capacity: isize,
        source: *const c_void,
    ) -> *mut c_void;
    fn CFStringNormalize(string: *mut c_void, form: isize);
    fn CFStringGetLength(string: *const c_void) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetCString(
        string: *const c_void,
        buffer: *mut c_char,
        capacity: isize,
        encoding: u32,
    ) -> u8;
    fn CFRelease(value: *const c_void);
}

struct OwnedString(*mut c_void);

impl Drop for OwnedString {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0) };
    }
}

pub(super) fn compose(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    let len = isize::try_from(text.len()).expect("path length fits CFIndex");
    let source = unsafe { CFStringCreateWithBytes(ptr::null(), text.as_ptr(), len, UTF8, 0) };
    assert!(!source.is_null(), "Core Foundation rejected UTF-8 path");
    let source = OwnedString(source.cast_mut());
    let normalized = unsafe { CFStringCreateMutableCopy(ptr::null(), 0, source.0) };
    assert!(
        !normalized.is_null(),
        "Core Foundation could not normalize path"
    );
    let normalized = OwnedString(normalized);
    unsafe { CFStringNormalize(normalized.0, COMPOSE) };
    let length = unsafe { CFStringGetLength(normalized.0) };
    let capacity = unsafe { CFStringGetMaximumSizeForEncoding(length, UTF8) }
        .checked_add(1)
        .filter(|size| *size > 0)
        .expect("normalized path length fits CFIndex");
    let mut buffer = vec![0_u8; usize::try_from(capacity).expect("positive path capacity")];
    let converted =
        unsafe { CFStringGetCString(normalized.0, buffer.as_mut_ptr().cast(), capacity, UTF8) };
    assert_ne!(
        converted, 0,
        "Core Foundation could not encode normalized path"
    );
    buffer.truncate(
        buffer
            .iter()
            .position(|byte| *byte == 0)
            .expect("C string terminator"),
    );
    Cow::Owned(String::from_utf8(buffer).expect("Core Foundation UTF-8 encoding"))
}
