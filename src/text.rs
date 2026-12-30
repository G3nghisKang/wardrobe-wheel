//! The tab's texts, served through the game's own text lookup. Top, Bottoms, Shoes and the category title use stock
//! keys, so the game translates them itself.

use std::ffi::{CStr, c_char, c_void};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

const RVA_TEXT_LOOKUP: usize = 0x0375_D280;
const TEXT_LOOKUP_ENTRY: &[u8] = &[0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x40, 0x45, 0x31, 0xC9, 0x31, 0xF6];

// The wheel's tab bar (left -> right): WEAPONS | stock VEHICLE pill, shown as ITEMS | stock ITEMS pill, shown as CLOTHES.
const TAB_VEHICLE_LO: u32 = 0x155a_962c;
const TAB_VEHICLE_UP: u32 = 0x8f4c_1e6f;
const TAB_ITEMS_LO: u32 = 0xbdc3_1176;
const TAB_ITEMS_UP: u32 = 0xf522_df79;
/// The wheel's use prompt.
const TXT_PROMPT: u32 = 0xdd55_35f5;
// Keys of our own.
pub(crate) const TXT_BRA: u32 = 0xBEBE_1001;
pub(crate) const TXT_UNDERWEAR: u32 = 0xBEBE_1002;
pub(crate) const TXT_ACCESSORIES: u32 = 0xBEBE_1003;
pub(crate) const TXT_JACKETS: u32 = 0xBEBE_1004;

struct Strings {
    tab: &'static CStr,
    bra: &'static CStr,
    underwear: &'static CStr,
    accessories: &'static CStr,
    jackets: &'static CStr,
    take_off: &'static CStr,
    put_on: &'static CStr,
}

static ENGLISH: Strings = Strings {
    tab: c"CLOTHES",
    bra: c"Bra / Pasties",
    underwear: c"Underwear",
    accessories: c"Accessories",
    jackets: c"Jackets",
    take_off: c"Take Off",
    put_on: c"Put On",
};

static GERMAN: Strings = Strings {
    tab: c"KLEIDUNG",
    bra: c"BH / Pasties",
    underwear: c"Unterwäsche",
    accessories: c"Accessoires",
    jackets: c"Jacken",
    take_off: c"Ausziehen",
    put_on: c"Anziehen",
};

static STRINGS: OnceLock<&'static Strings> = OnceLock::new();
static ORIG: AtomicUsize = AtomicUsize::new(0);
static PROMPT: AtomicU8 = AtomicU8::new(Prompt::Stock as u8);

/// What the wheel's use prompt says.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum Prompt {
    Stock,
    TakeOff,
    PutOn,
}

pub(crate) fn set_prompt(prompt: Prompt) {
    PROMPT.store(prompt as u8, Ordering::Relaxed);
}

/// `language = de | en | auto` from the ini text; auto (or anything else) follows Windows.
fn wants_german(ini: &str, windows_is_german: bool) -> bool {
    let value = ini.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case("language"));
    match value.map(|(_, v)| v.trim().to_ascii_lowercase()).as_deref() {
        Some("de") => true,
        Some("en") => false,
        _ => windows_is_german,
    }
}

unsafe extern "system" fn hook_text_lookup(ctx: *mut c_void, hash: u32, flag: u32) -> *const c_char {
    type Lookup = unsafe extern "system" fn(*mut c_void, u32, u32) -> *const c_char;
    // SAFETY: the trampoline the detour stored before this hook could run; same arguments.
    let stock = |hash| unsafe {
        let orig: Lookup = std::mem::transmute(ORIG.load(Ordering::Acquire));
        orig(ctx, hash, flag)
    };
    if !crate::active() {
        return stock(hash);
    }
    let Some(s) = STRINGS.get() else { return stock(hash) };
    let ours = match hash {
        TAB_ITEMS_LO | TAB_ITEMS_UP => s.tab,
        // The game's own word for ITEMS moves one pill to the left.
        TAB_VEHICLE_LO => return stock(TAB_ITEMS_LO),
        TAB_VEHICLE_UP => return stock(TAB_ITEMS_UP),
        TXT_BRA => s.bra,
        TXT_UNDERWEAR => s.underwear,
        TXT_ACCESSORIES => s.accessories,
        TXT_JACKETS => s.jackets,
        TXT_PROMPT => match PROMPT.load(Ordering::Relaxed) {
            p if p == Prompt::TakeOff as u8 => s.take_off,
            p if p == Prompt::PutOn as u8 => s.put_on,
            _ => return stock(hash),
        },
        _ => return stock(hash),
    };
    ours.as_ptr()
}

pub(crate) fn install(host: crate::vise::Host) -> Result<(), String> {
    let ini = crate::game::root_dir()
        .and_then(|r| std::fs::read_to_string(r.join("plugins").join("wardrobe_wheel.ini")).ok())
        .unwrap_or_default();
    // SAFETY: no arguments, no preconditions. The low 10 bits are the primary language; 7 is German.
    let windows_is_german = unsafe { GetUserDefaultUILanguage() } & 0x3FF == 7;
    let _ = STRINGS.set(if wants_german(&ini, windows_is_german) { &GERMAN } else { &ENGLISH });
    host.hook(RVA_TEXT_LOOKUP, TEXT_LOOKUP_ENTRY, hook_text_lookup as *const () as usize, &ORIG)
}

#[cfg(test)]
mod tests {
    use super::wants_german;

    #[test]
    fn ini_language_overrides_windows_and_auto_follows_it() {
        assert!(wants_german("; note\r\nLanguage = DE\r\n", false));
        assert!(!wants_german("language=en", true));
        assert!(wants_german("language = auto", true));
        assert!(!wants_german("", false));
    }
}
