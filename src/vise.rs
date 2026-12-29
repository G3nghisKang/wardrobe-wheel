//! The part of VISE's plugin ABI (`sdk/include/vise.h`, 1.6 and later) this plugin uses.

use std::ffi::c_void;
use std::sync::atomic::AtomicUsize;

pub type Status = i32;
pub const OK: Status = 0;
pub const ERR_ABI_MISMATCH: Status = 2;
pub const ERR_NOT_SUPPORTED: Status = 3;
const ERR_UNAVAILABLE: Status = 7;

pub const LOG_INFO: i32 = 2;
pub const LOG_WARN: i32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Str {
    pub data: *const u8,
    pub len: usize,
}

impl Str {
    pub const fn new(s: &str) -> Self {
        Self { data: s.as_ptr(), len: s.len() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Handle {
    pub id: u32,
    pub generation: u32,
}

#[repr(C)]
pub struct PluginInfo {
    pub size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub name: Str,
    pub version: Str,
    pub author: Str,
}

#[repr(C)]
pub struct ImageInfo {
    pub size: u32,
    pub coff_timestamp: u32,
    pub base_address: u64,
    pub image_size: u64,
    pub build: Str,
}

#[repr(C)]
pub struct HookDesc {
    pub size: u32,
    pub flags: u32,
    pub target_rva: u64,
    pub detour: *const c_void,
    pub original: *mut *mut c_void,
    pub expected: *const u8,
    pub expected_len: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct NativeCall {
    pub size: u32,
    pub arg_count: u32,
    pub return_count: u32,
    pub flags: u32,
    pub args: [u64; 32],
    pub returns: [u64; 4],
}

pub type TickFn = unsafe extern "C" fn(user: *mut c_void, dt_seconds: f64);
type Unused = *const c_void;

/// `vise_host_api_v1` up to `unregister_hook` (ABI 1.6). Later versions only append.
#[repr(C)]
pub struct HostApi {
    pub size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub ctx: *mut c_void,
    pub log: unsafe extern "C" fn(*mut c_void, i32, Str),
    pub register_tick: unsafe extern "C" fn(*mut c_void, TickFn, *mut c_void, *mut Handle) -> Status,
    pub unregister_tick_to_unregister_ui: [Unused; 4],
    pub invoke_native: unsafe extern "C" fn(*mut c_void, u64, *mut NativeCall) -> Status,
    pub invoke_interface_to_is_menu_open: [Unused; 3],
    pub target_image: unsafe extern "C" fn(*mut c_void, *mut ImageInfo) -> Status,
    pub subscribe_event_to_return_to_pause_entry: [Unused; 14],
    pub register_hook: unsafe extern "C" fn(*mut c_void, *const HookDesc, *mut Handle) -> Status,
    pub unregister_hook: Unused,
}

/// The host, checked to offer everything above. VISE keeps its table alive until the plugin has shut down.
#[derive(Clone, Copy)]
pub struct Host(&'static HostApi);

// SAFETY: a table of functions VISE lets plugins call from any thread (natives aside, which only run on ticks).
unsafe impl Send for Host {}
unsafe impl Sync for Host {}

impl Host {
    /// # Safety
    /// `api` is null or the table VISE passed to `vise_plugin_init`.
    pub unsafe fn new(api: *const HostApi) -> Option<Self> {
        // SAFETY: every version of the table starts with the same three fields.
        let api = unsafe { api.as_ref() }?;
        (api.size as usize >= size_of::<HostApi>() && api.abi_major == 1 && api.abi_minor >= 6).then_some(Self(api))
    }

    pub fn log(self, level: i32, text: &str) {
        // SAFETY: the host's own function and context; the text is borrowed for the call.
        unsafe { (self.0.log)(self.0.ctx, level, Str::new(text)) }
    }

    pub fn image_base(self) -> Result<usize, String> {
        let mut info = ImageInfo {
            size: size_of::<ImageInfo>() as u32,
            coff_timestamp: 0,
            base_address: 0,
            image_size: 0,
            build: Str::new(""),
        };
        // SAFETY: as above, with a struct of the declared size.
        match unsafe { (self.0.target_image)(self.0.ctx, &mut info) } {
            OK => Ok(info.base_address as usize),
            status => Err(format!("VISE knows no game image (status {status})")),
        }
    }

    pub fn on_tick(self, f: TickFn) -> Result<(), String> {
        // SAFETY: as above; `f` stays loaded as long as the plugin runs.
        match unsafe { (self.0.register_tick)(self.0.ctx, f, std::ptr::null_mut(), &mut Handle::default()) } {
            OK => Ok(()),
            status => Err(format!("VISE refused the tick (status {status})")),
        }
    }

    /// Puts `detour` in front of the game function at `rva`, which must start with `entry`. `original` receives the way
    /// to call it before the hook goes live. VISE removes the hook when the plugin stops.
    pub fn hook(self, rva: usize, entry: &'static [u8], detour: usize, original: &'static AtomicUsize) -> Result<(), String> {
        let desc = HookDesc {
            size: size_of::<HookDesc>() as u32,
            flags: 0,
            target_rva: rva as u64,
            detour: detour as *const c_void,
            original: original.as_ptr().cast(),
            expected: entry.as_ptr(),
            expected_len: entry.len() as u32,
            reserved: 0,
        };
        let mut attempts = 0;
        loop {
            // SAFETY: as above; the detour has the function's signature or preserves every register.
            match unsafe { (self.0.register_hook)(self.0.ctx, &desc, &mut Handle::default()) } {
                OK => return Ok(()),
                // A game thread was inside the bytes to patch.
                ERR_UNAVAILABLE if attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                status => return Err(format!("VISE refused the hook at +{rva:#x} (status {status}, see vise.log)")),
            }
        }
    }

    /// Calls a native; only valid inside a tick. Returns its first two return slots.
    pub fn native(self, hash: u64, args: &[u64]) -> Result<[u64; 2], Status> {
        let mut call = NativeCall {
            size: size_of::<NativeCall>() as u32,
            arg_count: args.len() as u32,
            return_count: 0,
            flags: 0,
            args: [0; 32],
            returns: [0; 4],
        };
        call.args[..args.len()].copy_from_slice(args);
        // SAFETY: as above, on the script tick.
        match unsafe { (self.0.invoke_native)(self.0.ctx, hash, &mut call) } {
            OK => Ok([call.returns[0], call.returns[1]]),
            status => Err(status),
        }
    }
}
