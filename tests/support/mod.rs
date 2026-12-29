//! A stand-in for VISE's host table: hooks through a plain detour, ticks and natives recorded for the test.

mod detour;

use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use wardrobe_wheel::vise::{self, Handle, HookDesc, HostApi, ImageInfo, NativeCall, PluginInfo, Status, Str, TickFn};

static BASE: AtomicUsize = AtomicUsize::new(0);
static TICK: Mutex<Option<TickFn>> = Mutex::new(None);
pub static NATIVES: Mutex<Vec<(u64, Vec<u64>)>> = Mutex::new(Vec::new());

unsafe extern "C" fn log(_: *mut c_void, _level: i32, text: Str) {
    let bytes = unsafe { std::slice::from_raw_parts(text.data, text.len) };
    println!("[vise] {}", String::from_utf8_lossy(bytes));
}
unsafe extern "C" fn register_tick(_: *mut c_void, f: TickFn, _: *mut c_void, _: *mut Handle) -> Status {
    *TICK.lock().unwrap() = Some(f);
    vise::OK
}
unsafe extern "C" fn target_image(_: *mut c_void, out: *mut ImageInfo) -> Status {
    unsafe { (*out).base_address = BASE.load(SeqCst) as u64 };
    vise::OK
}
unsafe extern "C" fn invoke_native(_: *mut c_void, hash: u64, call: *mut NativeCall) -> Status {
    let call = unsafe { &mut *call };
    NATIVES.lock().unwrap().push((hash, call.args[..call.arg_count as usize].to_vec()));
    call.returns = [0xAA, 0xBB, 0, 0];
    vise::OK
}
unsafe extern "C" fn register_hook(_: *mut c_void, desc: *const HookDesc, _: *mut Handle) -> Status {
    let d = unsafe { &*desc };
    let expected = unsafe { std::slice::from_raw_parts(d.expected, d.expected_len as usize) };
    let original = unsafe { AtomicUsize::from_ptr(d.original.cast()) };
    let target = BASE.load(SeqCst) + d.target_rva as usize;
    match unsafe { detour::detour(target, expected, &[], d.detour as usize, original) } {
        Ok(()) => vise::OK,
        Err(e) => {
            println!("{e}");
            vise::ERR_NOT_SUPPORTED
        }
    }
}

#[allow(dead_code)] // real_exe never runs the game
pub fn tick() {
    let f = *TICK.lock().unwrap();
    unsafe { f.expect("no tick registered")(std::ptr::null_mut(), 0.016) };
}

pub fn load_plugin(base: usize) -> Status {
    BASE.store(base, SeqCst);
    let unused = std::ptr::null();
    let host = Box::leak(Box::new(HostApi {
        size: size_of::<HostApi>() as u32,
        abi_major: 1,
        abi_minor: 11,
        ctx: std::ptr::null_mut(),
        log,
        register_tick,
        unregister_tick_to_unregister_ui: [unused; 4],
        invoke_native,
        invoke_interface_to_is_menu_open: [unused; 3],
        target_image,
        subscribe_event_to_return_to_pause_entry: [unused; 14],
        register_hook,
        unregister_hook: unused,
    }));
    let mut info = std::mem::MaybeUninit::<PluginInfo>::zeroed();
    unsafe { wardrobe_wheel::vise_plugin_init(host, info.as_mut_ptr()) }
}
