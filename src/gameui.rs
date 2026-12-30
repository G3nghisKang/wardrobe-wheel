//! VISE's game UI table (`vise_gameui_api_v1`): the entries used here, by their offset. The table only grows at its end.

use std::ffi::{CStr, c_void};

use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

use crate::vise::Status;

const TEXT_CLEAR: usize = 624;
const PICTURE_RGBA: usize = 592;
const TEXT_OVERRIDE: usize = 720;
const TABLE_SIZE: usize = TEXT_OVERRIDE + 8;
const API_VERSION: u32 = 1;

/// The table's context and the function at `offset`, if this VISE has it.
fn entry(offset: usize) -> Option<(*mut c_void, unsafe extern "C" fn())> {
    #[repr(C, align(8))]
    struct Table([u8; TABLE_SIZE]);
    let mut table = Table([0; TABLE_SIZE]);
    let at = table.0.as_mut_ptr();
    // SAFETY: VISE's export copies at most the given size and stores the copied size first; the fields read are inside.
    unsafe {
        let core = GetModuleHandleA(c"vise_core.dll".as_ptr().cast());
        if core.is_null() {
            return None;
        }
        let get = GetProcAddress(core, c"vise_core_get_gameui_api".as_ptr().cast())?;
        let get: unsafe extern "C" fn(*mut u8, u32) -> i32 = std::mem::transmute(get);
        if get(at, TABLE_SIZE as u32) == 0
            || (at.cast::<u32>().read() as usize) < offset + 8
            || at.add(4).cast::<u32>().read() != API_VERSION
        {
            return None;
        }
        let ctx = at.add(16).cast::<*mut c_void>().read();
        Some((ctx, at.add(offset).cast::<Option<unsafe extern "C" fn()>>().read()?))
    }
}

/// Hands the game a `size` x `size` RGBA8 picture; its key, or why not (None: VISE does not offer it yet).
pub(crate) fn picture(name: &CStr, size: u32, pixels: &[u8]) -> Result<u64, Option<Status>> {
    type Picture = unsafe extern "C" fn(*mut c_void, *const i8, u32, u32, *const u8, usize, *mut u64) -> Status;
    let (ctx, f) = entry(PICTURE_RGBA).ok_or(None)?;
    let mut key = 0;
    // SAFETY: VISE's own function and context; the pixels are borrowed for the call.
    let status = unsafe {
        let f: Picture = std::mem::transmute(f);
        f(ctx, name.as_ptr().cast(), size, size, pixels.as_ptr(), pixels.len(), &mut key)
    };
    if status == crate::vise::OK { Ok(key) } else { Err(Some(status)) }
}

pub(crate) fn has_text_override() -> bool {
    entry(TEXT_OVERRIDE).is_some()
}

/// Serves `words` for every lookup of `hash`. The first time for a hash only works on VISE's tick.
pub(crate) fn text_override(hash: u32, words: &CStr) -> Option<Status> {
    let (ctx, f) = entry(TEXT_OVERRIDE)?;
    // SAFETY: VISE's own function and context; the words are copied.
    Some(unsafe {
        let f: unsafe extern "C" fn(*mut c_void, u32, *const i8) -> Status = std::mem::transmute(f);
        f(ctx, hash, words.as_ptr().cast())
    })
}

/// The game's own words for `hash` again.
pub(crate) fn text_clear(hash: u32) {
    if let Some((ctx, f)) = entry(TEXT_CLEAR) {
        // SAFETY: VISE's own function and context.
        unsafe {
            let f: unsafe extern "C" fn(*mut c_void, u32) -> Status = std::mem::transmute(f);
            f(ctx, hash);
        }
    }
}
