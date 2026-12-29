//! Inline x86-64 detours that chain onto detours other mods already placed.
//! From bbc-mods `payload/src/larp_loader.rs` (fxceless, GPL-3.0-or-later).

use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY, VirtualAlloc, VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const JUMP: [u8; 6] = [0xFF, 0x25, 0, 0, 0, 0];
const JUMP_LEN: usize = JUMP.len() + 8;
const MAX_DISPLACED: usize = 19;
const SLOT: usize = (JUMP_LEN + MAX_DISPLACED + JUMP_LEN).next_multiple_of(16);
const PAGE: usize = 0x1000;
const REACH: usize = 0x6000_0000;

struct InstalledDetour {
    target: usize,
    orig_bytes: Vec<u8>,
    /// Address of the 8-byte absolute hook pointer cell in the active jump stub
    /// (`relay + 6` for near `FF 25` relays, `target + 6` for in-place `FF 25`,
    /// or `target + 2` for in-place `48 B8 <imm64> FF E0`).
    hook_ptr_addr: usize,
    flush_addr: usize,
    flush_len: usize,
    current_hook: usize,
}

static PAGES: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
static DETOURS: Mutex<Vec<InstalledDetour>> = Mutex::new(Vec::new());

fn is_committed_exec(addr: usize, len: usize) -> bool {
    const EXEC_MASK: u32 =
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if addr < 0x10000 {
        return false;
    }
    let mut mbi = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
    let got = unsafe {
        VirtualQuery(
            addr as *const c_void,
            mbi.as_mut_ptr(),
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if got == 0 {
        return false;
    }
    let mbi = unsafe { mbi.assume_init() };
    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    mbi.State == MEM_COMMIT
        && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
        && (mbi.Protect & EXEC_MASK) != 0
        && region_end >= end
}

fn is_committed_read(addr: usize, len: usize) -> bool {
    const READ_MASK: u32 = PAGE_READONLY
        | PAGE_READWRITE
        | PAGE_WRITECOPY
        | PAGE_EXECUTE_READ
        | PAGE_EXECUTE_READWRITE
        | PAGE_EXECUTE_WRITECOPY;
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if addr < 0x10000 {
        return false;
    }
    let mut mbi = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
    let got = unsafe {
        VirtualQuery(
            addr as *const c_void,
            mbi.as_mut_ptr(),
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if got == 0 {
        return false;
    }
    let mbi = unsafe { mbi.assume_init() };
    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    mbi.State == MEM_COMMIT
        && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
        && (mbi.Protect & READ_MASK) != 0
        && region_end >= end
}

enum ExternalDetour {
    /// 5-byte `E9 rel32` at `target` jumping to committed executable `prev_dest`
    /// (covers `larp_loader::detour` relays, already-chained `FF 25` stubs, MinHook/Retours
    /// trampolines, `larp-amd` `route.rs`, and `protagonist-swap-mod` / `callhook` entry thunks).
    Rel32 { prev_dest: usize },
    /// 14-byte `FF 25 00 00 00 00 <u64>` absolute indirect jump at `target`.
    AbsFf25 { prev_dest: usize },
    /// 6-byte `FF 25 <rip32>` (`disp32 != 0`) RIP-relative indirect jump at `target`
    /// (used by Detours / SafetyHook / MinHook indirect stubs).
    RipFf25 { prev_dest: usize },
    /// 12-byte `48 B8 <u64> FF E0` (`mov rax, imm64; jmp rax`) at `target`.
    AbsMovRaxJmp { prev_dest: usize },
    /// 2-byte `EB F9` hotpatch short jump at `target` jumping back 5 bytes to an `E9 rel32` at
    /// `target - 5`.
    HotpatchRel32 { jump_site: usize, prev_dest: usize },
}

/// Detects an already-installed external detour at `target` so `bbc_mods.dll` can chain cleanly
/// ahead of it without mutating the host's own trampoline/relay page.
///
/// Only called AFTER verifying `target` does not start with the unhooked `displaced` prologue.
unsafe fn detect_external_detour(target: usize) -> Option<ExternalDetour> {
    if !is_committed_exec(target, 5) {
        return None;
    }
    let cur5 = unsafe { std::slice::from_raw_parts(target as *const u8, 5) };
    if cur5[0] == 0xE9 {
        let old_rel = i32::from_le_bytes([cur5[1], cur5[2], cur5[3], cur5[4]]);
        let prev_dest = (target + 5).wrapping_add_signed(old_rel as isize);
        if prev_dest == target || !is_committed_exec(prev_dest, 1) {
            return None;
        }
        // Extra sanity check when `prev_dest` is itself a `FF 25 00 00 00 00 <u64>` relay:
        // make sure the indirect target inside the relay is also committed executable.
        if is_committed_exec(prev_dest, JUMP_LEN) {
            let hdr = unsafe { std::slice::from_raw_parts(prev_dest as *const u8, JUMP_LEN) };
            if hdr[0..JUMP.len()] == JUMP {
                let inner = u64::from_le_bytes(hdr[JUMP.len()..JUMP_LEN].try_into().ok()?) as usize;
                if inner == prev_dest || !is_committed_exec(inner, 1) {
                    return None;
                }
            }
        }
        return Some(ExternalDetour::Rel32 { prev_dest });
    }
    if cur5[0] == 0xFF && cur5[1] == 0x25 && is_committed_exec(target, 6) {
        let cur6 = unsafe { std::slice::from_raw_parts(target as *const u8, 6) };
        let disp = i32::from_le_bytes([cur6[2], cur6[3], cur6[4], cur6[5]]);
        if disp == 0 {
            if is_committed_exec(target, JUMP_LEN) {
                let cur14 = unsafe { std::slice::from_raw_parts(target as *const u8, JUMP_LEN) };
                let prev_dest = u64::from_le_bytes(cur14[JUMP.len()..JUMP_LEN].try_into().ok()?) as usize;
                if prev_dest != target && is_committed_exec(prev_dest, 1) {
                    return Some(ExternalDetour::AbsFf25 { prev_dest });
                }
            }
        } else {
            let slot_addr = (target + 6).wrapping_add_signed(disp as isize);
            if is_committed_read(slot_addr, 8) {
                let prev_dest = unsafe { (slot_addr as *const u64).read_unaligned() } as usize;
                if prev_dest != target && is_committed_exec(prev_dest, 1) {
                    return Some(ExternalDetour::RipFf25 { prev_dest });
                }
            }
        }
    }
    if cur5[0] == 0x48 && cur5[1] == 0xB8 && is_committed_exec(target, 12) {
        let cur12 = unsafe { std::slice::from_raw_parts(target as *const u8, 12) };
        if cur12[10] == 0xFF && cur12[11] == 0xE0 {
            let prev_dest = u64::from_le_bytes(cur12[2..10].try_into().ok()?) as usize;
            if prev_dest != target && is_committed_exec(prev_dest, 1) {
                return Some(ExternalDetour::AbsMovRaxJmp { prev_dest });
            }
        }
    }
    if cur5[0] == 0xEB && cur5[1] == 0xF9 {
        if let Some(jump_site) = target.checked_sub(5)
            && is_committed_exec(jump_site, 5)
        {
            let pre5 = unsafe { std::slice::from_raw_parts(jump_site as *const u8, 5) };
            if pre5[0] == 0xE9 {
                let old_rel = i32::from_le_bytes([pre5[1], pre5[2], pre5[3], pre5[4]]);
                let prev_dest = target.wrapping_add_signed(old_rel as isize);
                if prev_dest != target && prev_dest != jump_site && is_committed_exec(prev_dest, 1) {
                    return Some(ExternalDetour::HotpatchRel32 { jump_site, prev_dest });
                }
            }
        }
    }
    None
}

fn alloc_near(target: usize) -> Result<usize, String> {
    const GRANULE: usize = 0x1_0000;
    let above = target.next_multiple_of(GRANULE);
    for k in 0..(1usize << 14) {
        for hint in [
            target.checked_sub(GRANULE + k * GRANULE),
            Some(above + k * GRANULE),
        ] {
            let Some(hint) = hint else { continue };
            let p = unsafe {
                VirtualAlloc(
                    hint as *const c_void,
                    PAGE,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if !p.is_null() {
                return Ok(p as usize);
            }
        }
    }
    Err(format!("no free executable page near {target:#x}"))
}

/// Places a 5-byte `jmp rel32` detour at `target`, verifying `displaced` bytes first and
/// adjusting any RIP-relative 32-bit displacements listed in `rip_relative`.
///
/// # Safety
/// Called before the title starts executing.
pub unsafe fn detour(
    target: usize,
    displaced: &[u8],
    rip_relative: &[usize],
    hook: usize,
    original: &AtomicUsize,
) -> Result<(), String> {
    let len = displaced.len();
    if !(5..=MAX_DISPLACED).contains(&len) {
        return Err(format!("invalid detour length {len}"));
    }
    if let Some(&at) = rip_relative.iter().find(|&&at| at + 4 > len) {
        return Err(format!("rip_relative offset {at} out of bounds"));
    }

    // Support chaining multiple mods / plugins on the same target address: if another mod already
    // detoured `target` with matching original bytes, redirect the existing stub's hook pointer
    // (`hook_ptr_addr`) to the new `hook` and hand the previous hook back in `original`.
    let mut detours = DETOURS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = detours.iter_mut().find(|d| d.target == target) {
        let min_len = existing.orig_bytes.len().min(len);
        if existing.orig_bytes[..min_len] != displaced[..min_len] {
            return Err(format!("chained detour bytes differ at {target:#x}"));
        }
        let prev_hook = existing.current_hook;
        let ptr_addr = existing.hook_ptr_addr;
        unsafe {
            let mut old = 0u32;
            if VirtualProtect(ptr_addr as *const _, 8, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                return Err(format!("VirtualProtect(chain relay {ptr_addr:#x}) failed"));
            }
            std::ptr::copy_nonoverlapping((hook as u64).to_le_bytes().as_ptr(), ptr_addr as *mut u8, 8);
            VirtualProtect(ptr_addr as *const _, 8, old, &mut old);
            FlushInstructionCache(GetCurrentProcess(), existing.flush_addr as *const _, existing.flush_len);
        }
        existing.current_hook = hook;
        original.store(prev_hook, Ordering::Release);
        return Ok(());
    }

    // If `target` no longer holds the unhooked `displaced` bytes, check whether an external host
    // or earlier loader already installed a standard detour (`E9 rel32`, `FF 25 00 00 00 00 <u64>`,
    // or `48 B8 <u64> FF E0`) and chain cleanly ahead of it without touching its own trampoline.
    if unsafe { std::slice::from_raw_parts(target as *const u8, len) } != displaced {
        match unsafe { detect_external_detour(target) } {
            Some(ExternalDetour::Rel32 { prev_dest }) => {
                let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
                let serves = |&(page, used): &(usize, usize)| {
                    page.abs_diff(target) <= REACH && used + SLOT <= PAGE
                };
                let index = match pages.iter().position(serves) {
                    Some(i) => i,
                    None => {
                        let page = alloc_near(target)?;
                        pages.push((page, 0));
                        pages.len() - 1
                    }
                };
                let (page, used) = pages[index];
                let relay = page + used;
                let new_rel = i32::try_from(relay as i64 - (target + 5) as i64)
                    .map_err(|_| format!("chained relay {relay:#x} out of rel32 reach"))?;

                let mut stub = [0u8; JUMP_LEN];
                stub[0..JUMP.len()].copy_from_slice(&JUMP);
                stub[JUMP.len()..JUMP_LEN].copy_from_slice(&(hook as u64).to_le_bytes());

                unsafe {
                    let mut old = 0u32;
                    if VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain relay {page:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping(stub.as_ptr(), relay as *mut u8, stub.len());
                    VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READ, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), relay as *const _, stub.len());
                    pages[index].1 = used + SLOT;

                    original.store(prev_dest, Ordering::Release);

                    if VirtualProtect(target as *const _, 5, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain E9 target {target:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping(new_rel.to_le_bytes().as_ptr(), (target + 1) as *mut u8, 4);
                    VirtualProtect(target as *const _, 5, old, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), target as *const _, 5);
                }
                detours.push(InstalledDetour {
                    target,
                    orig_bytes: displaced.to_vec(),
                    hook_ptr_addr: relay + JUMP.len(),
                    flush_addr: relay,
                    flush_len: JUMP_LEN,
                    current_hook: hook,
                });
                return Ok(());
            }
            Some(ExternalDetour::AbsFf25 { prev_dest }) => {
                let ptr_addr = target + JUMP.len();
                unsafe {
                    original.store(prev_dest, Ordering::Release);
                    let mut old = 0u32;
                    if VirtualProtect(ptr_addr as *const _, 8, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain FF25 target {ptr_addr:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping((hook as u64).to_le_bytes().as_ptr(), ptr_addr as *mut u8, 8);
                    VirtualProtect(ptr_addr as *const _, 8, old, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), target as *const _, JUMP_LEN);
                }
                detours.push(InstalledDetour {
                    target,
                    orig_bytes: displaced.to_vec(),
                    hook_ptr_addr: ptr_addr,
                    flush_addr: target,
                    flush_len: JUMP_LEN,
                    current_hook: hook,
                });
                return Ok(());
            }
            Some(ExternalDetour::RipFf25 { prev_dest }) => {
                let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
                let serves = |&(page, used): &(usize, usize)| {
                    page.abs_diff(target) <= REACH && used + SLOT <= PAGE
                };
                let index = match pages.iter().position(serves) {
                    Some(i) => i,
                    None => {
                        let page = alloc_near(target)?;
                        pages.push((page, 0));
                        pages.len() - 1
                    }
                };
                let (page, used) = pages[index];
                let relay = page + used;
                let new_rel = i32::try_from(relay as i64 - (target + 5) as i64)
                    .map_err(|_| format!("chained RipFf25 relay {relay:#x} out of rel32 reach"))?;

                let mut stub = [0u8; JUMP_LEN];
                stub[0..JUMP.len()].copy_from_slice(&JUMP);
                stub[JUMP.len()..JUMP_LEN].copy_from_slice(&(hook as u64).to_le_bytes());

                let mut patch6 = [0u8; 6];
                patch6[0] = 0xE9;
                patch6[1..5].copy_from_slice(&new_rel.to_le_bytes());
                patch6[5] = 0x90; // preserve exact 6-byte footprint of `FF 25 <rip32>`

                unsafe {
                    let mut old = 0u32;
                    if VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain relay {page:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping(stub.as_ptr(), relay as *mut u8, stub.len());
                    VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READ, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), relay as *const _, stub.len());
                    pages[index].1 = used + SLOT;

                    original.store(prev_dest, Ordering::Release);

                    if VirtualProtect(target as *const _, 6, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain RipFf25 target {target:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping(patch6.as_ptr(), target as *mut u8, 6);
                    VirtualProtect(target as *const _, 6, old, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), target as *const _, 6);
                }
                detours.push(InstalledDetour {
                    target,
                    orig_bytes: displaced.to_vec(),
                    hook_ptr_addr: relay + JUMP.len(),
                    flush_addr: relay,
                    flush_len: JUMP_LEN,
                    current_hook: hook,
                });
                return Ok(());
            }
            Some(ExternalDetour::AbsMovRaxJmp { prev_dest }) => {
                let ptr_addr = target + 2;
                unsafe {
                    original.store(prev_dest, Ordering::Release);
                    let mut old = 0u32;
                    if VirtualProtect(ptr_addr as *const _, 8, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain MOVRAX target {ptr_addr:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping((hook as u64).to_le_bytes().as_ptr(), ptr_addr as *mut u8, 8);
                    VirtualProtect(ptr_addr as *const _, 8, old, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), target as *const _, 12);
                }
                detours.push(InstalledDetour {
                    target,
                    orig_bytes: displaced.to_vec(),
                    hook_ptr_addr: ptr_addr,
                    flush_addr: target,
                    flush_len: 12,
                    current_hook: hook,
                });
                return Ok(());
            }
            Some(ExternalDetour::HotpatchRel32 { jump_site, prev_dest }) => {
                let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
                let serves = |&(page, used): &(usize, usize)| {
                    page.abs_diff(jump_site) <= REACH && used + SLOT <= PAGE
                };
                let index = match pages.iter().position(serves) {
                    Some(i) => i,
                    None => {
                        let page = alloc_near(jump_site)?;
                        pages.push((page, 0));
                        pages.len() - 1
                    }
                };
                let (page, used) = pages[index];
                let relay = page + used;
                let new_rel = i32::try_from(relay as i64 - (jump_site + 5) as i64)
                    .map_err(|_| format!("chained hotpatch relay {relay:#x} out of rel32 reach"))?;

                let mut stub = [0u8; JUMP_LEN];
                stub[0..JUMP.len()].copy_from_slice(&JUMP);
                stub[JUMP.len()..JUMP_LEN].copy_from_slice(&(hook as u64).to_le_bytes());

                unsafe {
                    let mut old = 0u32;
                    if VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain relay {page:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping(stub.as_ptr(), relay as *mut u8, stub.len());
                    VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READ, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), relay as *const _, stub.len());
                    pages[index].1 = used + SLOT;

                    original.store(prev_dest, Ordering::Release);

                    if VirtualProtect(jump_site as *const _, 5, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                        return Err(format!("VirtualProtect(chain hotpatch {jump_site:#x}) failed"));
                    }
                    std::ptr::copy_nonoverlapping(new_rel.to_le_bytes().as_ptr(), (jump_site + 1) as *mut u8, 4);
                    VirtualProtect(jump_site as *const _, 5, old, &mut old);
                    FlushInstructionCache(GetCurrentProcess(), jump_site as *const _, 5);
                }
                detours.push(InstalledDetour {
                    target,
                    orig_bytes: displaced.to_vec(),
                    hook_ptr_addr: relay + JUMP.len(),
                    flush_addr: relay,
                    flush_len: JUMP_LEN,
                    current_hook: hook,
                });
                return Ok(());
            }
            None => return Err(format!("entry bytes differ at {target:#x}")),
        }
    }

    let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
    let serves = |&(page, used): &(usize, usize)| page.abs_diff(target) <= REACH && used + SLOT <= PAGE;
    let index = match pages.iter().position(serves) {
        Some(i) => i,
        None => {
            let page = alloc_near(target)?;
            pages.push((page, 0));
            pages.len() - 1
        }
    };
    let (page, used) = pages[index];
    let relay = page + used;
    let copy = relay + JUMP_LEN;

    let mut code = Vec::with_capacity(SLOT);
    code.extend_from_slice(&JUMP);
    code.extend_from_slice(&(hook as u64).to_le_bytes());
    code.extend_from_slice(displaced);
    for &at in rip_relative {
        let field = JUMP_LEN + at;
        let old = i32::from_le_bytes(code[field..field + 4].try_into().unwrap());
        let aimed = (target + at + 4).wrapping_add_signed(old as isize);
        let new = i32::try_from(aimed as i64 - (copy + at + 4) as i64)
            .map_err(|_| format!("RIP target {aimed:#x} out of rel32 reach"))?;
        code[field..field + 4].copy_from_slice(&new.to_le_bytes());
    }
    code.extend_from_slice(&JUMP);
    code.extend_from_slice(&((target + len) as u64).to_le_bytes());
    let jump = i32::try_from(relay as i64 - (target + 5) as i64)
        .map_err(|_| format!("relay {relay:#x} out of rel32 reach"))?;

    unsafe {
        let mut old = 0u32;
        if VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
            return Err(format!("VirtualProtect(relay {page:#x}) failed"));
        }
        std::ptr::copy_nonoverlapping(code.as_ptr(), relay as *mut u8, code.len());
        VirtualProtect(page as *const _, PAGE, PAGE_EXECUTE_READ, &mut old);
        FlushInstructionCache(GetCurrentProcess(), relay as *const _, code.len());
        pages[index].1 = used + SLOT;
        original.store(copy, Ordering::Release);

        if VirtualProtect(target as *const _, len, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
            return Err(format!("VirtualProtect(target {target:#x}) failed"));
        }
        let entry = std::slice::from_raw_parts_mut(target as *mut u8, len);
        entry[0] = 0xE9;
        entry[1..5].copy_from_slice(&jump.to_le_bytes());
        entry[5..].fill(0xCC);
        VirtualProtect(target as *const _, len, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), target as *const _, len);
    }
    detours.push(InstalledDetour {
        target,
        orig_bytes: displaced.to_vec(),
        hook_ptr_addr: relay + JUMP.len(),
        flush_addr: relay,
        flush_len: JUMP_LEN,
        current_hook: hook,
    });
    Ok(())
}
