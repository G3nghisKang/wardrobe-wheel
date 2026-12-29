//! The mapped game: its base, safe reads of its memory, and this mod's log file.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{LazyLock, OnceLock};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

static BASE: AtomicUsize = AtomicUsize::new(0);
static CLOCK: LazyLock<Instant> = LazyLock::new(Instant::now);
static LINES: OnceLock<Sender<String>> = OnceLock::new();
static WRITTEN: AtomicU32 = AtomicU32::new(0);
const MAX_LINES: u32 = 20_000;

pub(crate) fn set(base: usize) {
    BASE.store(base, Ordering::Release);
}

pub(crate) fn base() -> usize {
    BASE.load(Ordering::Relaxed)
}

/// Milliseconds since the mod started.
pub(crate) fn ms() -> u128 {
    CLOCK.elapsed().as_millis()
}

/// Reads game memory; an unreadable address gives `None`, never a fault.
pub(crate) fn read<T: Copy + Default>(at: usize) -> Option<T> {
    if !(0x10000..=0x7FFF_FFFF_FFFF).contains(&at) {
        return None;
    }
    let mut v = T::default();
    let mut got = 0usize;
    // SAFETY: ReadProcessMemory checks the source range itself and fails instead of faulting.
    let ok = unsafe {
        ReadProcessMemory(GetCurrentProcess(), at as *const _, (&raw mut v).cast(), size_of::<T>(), &mut got)
    };
    (ok != 0 && got == size_of::<T>()).then_some(v)
}

/// The launcher's folder, which holds `plugins` and `logs`.
pub(crate) fn root_dir() -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.parent()?.to_path_buf())
}

/// Queues a line for `logs/wardrobe-wheel.log`; the file is written off the game's threads.
pub(crate) fn log(line: String) {
    if let Some(tx) = LINES.get()
        && WRITTEN.fetch_add(1, Ordering::Relaxed) < MAX_LINES
    {
        let _ = tx.send(line);
    }
}

pub(crate) fn start_log() {
    let (tx, rx) = channel();
    if LINES.set(tx).is_ok() {
        let _ = std::thread::Builder::new().name("wardrobe-wheel-log".into()).spawn(move || write_log(rx));
    }
}

fn write_log(rx: Receiver<String>) {
    let Some(dir) = root_dir().map(|r| r.join("logs")) else { return };
    let _ = std::fs::create_dir_all(&dir);
    let Ok(mut file) = std::fs::File::create(dir.join("wardrobe-wheel.log")) else { return };
    for line in rx {
        let _ = writeln!(file, "{line}");
    }
}
