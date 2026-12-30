//! A stand-in for `vise_core.dll` with the text part of its game UI table, for the test where the text hook is refused.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

const SIZE: usize = 952;
const UNAVAILABLE: i32 = 7;

static ON_TICK: AtomicBool = AtomicBool::new(false);
/// hash -> (words, served)
static TEXTS: Mutex<Option<HashMap<u32, (&'static CStr, bool)>>> = Mutex::new(None);

unsafe extern "C" fn text_override(_: *mut c_void, hash: u32, words: *const c_char) -> i32 {
    let mut texts = TEXTS.lock().unwrap();
    let texts = texts.get_or_insert_default();
    // As in VISE: a hash is claimed on the tick; after that its words change from any thread.
    if !texts.contains_key(&hash) && !ON_TICK.load(SeqCst) {
        return UNAVAILABLE;
    }
    let words = Box::leak(CString::from(unsafe { CStr::from_ptr(words) }).into_boxed_c_str());
    texts.insert(hash, (words, true));
    0
}

unsafe extern "C" fn text_clear(_: *mut c_void, hash: u32) -> i32 {
    if let Some(text) = TEXTS.lock().unwrap().get_or_insert_default().get_mut(&hash) {
        text.1 = false;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vise_core_get_gameui_api(out: *mut u8, size: u32) -> i32 {
    let mut table = [0u64; SIZE / 8];
    let copied = SIZE.min(size as usize);
    table[0] = 1 << 32 | copied as u64; // size, version
    table[2] = 1; // context
    table[624 / 8] = text_clear as *const () as u64;
    table[720 / 8] = text_override as *const () as u64;
    unsafe { std::ptr::copy_nonoverlapping(table.as_ptr().cast(), out, copied) };
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn test_on_tick(on: bool) {
    ON_TICK.store(on, SeqCst);
}

/// What the game's lookup of `hash` finds in VISE; null: the game's own words.
#[unsafe(no_mangle)]
pub extern "C" fn test_text(hash: u32) -> *const c_char {
    match TEXTS.lock().unwrap().get_or_insert_default().get(&hash) {
        Some((words, true)) => words.as_ptr(),
        _ => std::ptr::null(),
    }
}
