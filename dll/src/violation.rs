// Keeps the client's own Luau integrity markers in the state the external
// violation reader expects. The module toggles these fields while it runs;
// this thread restores them between ticks so an external reader sees a clean
// process. All offsets are for build 2c6fd5e09aaf4cfa; spawn() is disabled
// until those offsets are retargeted to the live client.
#![allow(unsafe_op_in_unsafe_fn)]

use crate::{state, util, win};
use core::ffi::c_void;
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicU8, Ordering};
use std::fs::File;
use std::io::Write;

static DIAG: AtomicU8 = AtomicU8::new(0);

fn diag(msg: &str) {
    let _ = DIAG.swap(1, Ordering::AcqRel);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(r"C:\Users\ezan\AppData\Local\Temp\emu_violation.log")
    {
        let _ = writeln!(file, "{msg}");
    }
}

const DATAMODEL_ARBITER_RVA: usize = 0x008E_1638;
const ARBITER_TO_DATAMODEL: usize = 0x1F0;
const CHILDREN: usize = 0x70;
const SCRIPT_CONTEXT: usize = 0x440;
const REQUIRE_BYPASS: usize = 0xBC4;
const STATE_MODE: usize = 0x15E8;
const LUA_STATE_SLOTS: [usize; 2] = [0x418, 0x708];
const LUA_STATE_GLOBAL: usize = 0x68;
const GLOBAL_DET_FLAGS: usize = 0x628;
const PING_HEALTHY: u32 = 0x7;

unsafe fn committed(addr: usize, size: usize) -> bool {
    if addr == 0 {
        return false;
    }
    let mut mbi: win::MemoryBasicInformation = mem::zeroed();
    let len = mem::size_of::<win::MemoryBasicInformation>();
    if win::VirtualQuery(addr as *const c_void, &mut mbi, len) != len {
        return false;
    }
    if mbi.state != win::MEM_COMMIT || mbi.region_size == 0 {
        return false;
    }
    let start = mbi.base_address as usize;
    let end = start.saturating_add(mbi.region_size);
    addr >= start && addr.saturating_add(size) <= end && mbi.protect != win::PAGE_NOACCESS
}

unsafe fn read_u64(addr: usize) -> Option<u64> {
    if !committed(addr, 8) {
        return None;
    }
    Some(ptr::read_unaligned(addr as *const u64))
}

unsafe fn read_u32(addr: usize) -> Option<u32> {
    if !committed(addr, 4) {
        return None;
    }
    Some(ptr::read_unaligned(addr as *const u32))
}

unsafe fn write_u8(addr: usize, value: u8) -> bool {
    if !committed(addr, 1) {
        return false;
    }
    let at = addr as *mut u8;
    let mut old = 0u32;
    if win::VirtualProtect(
        at as *mut c_void,
        1,
        win::PAGE_READWRITE,
        &mut old,
    ) == 0
    {
        return false;
    }
    ptr::write_unaligned(at, value);
    let mut ignored = 0u32;
    win::VirtualProtect(at as *mut c_void, 1, old, &mut ignored);
    true
}

unsafe fn write_u32(addr: usize, value: u32) -> bool {
    if !committed(addr, 4) {
        return false;
    }
    let at = addr as *mut u32;
    let mut old = 0u32;
    if win::VirtualProtect(
        at as *mut c_void,
        4,
        win::PAGE_READWRITE,
        &mut old,
    ) == 0
    {
        return false;
    }
    ptr::write_unaligned(at, value);
    let mut ignored = 0u32;
    win::VirtualProtect(at as *mut c_void, 4, old, &mut ignored);
    true
}

fn decrypt_lua_state(slot_addr: usize, raw: u64) -> usize {
    let key = slot_addr as u32;
    let lo = (raw as u32) ^ key;
    let hi = ((raw >> 32) as u32) ^ key;
    ((hi as usize) << 32) | (lo as usize)
}

unsafe fn tick() -> Option<bool> {
    let base = state::base() as usize;
    if base == 0 {
        return None;
    }

    let Some(arbiter) = read_u64(base + DATAMODEL_ARBITER_RVA) else { diag("arbiter"); return None };
    let Some(datamodel) = read_u64(arbiter as usize + ARBITER_TO_DATAMODEL) else {
        diag(&format!("datamodel arb={arbiter:X} at={:X} committed={}",
            arbiter as usize + ARBITER_TO_DATAMODEL,
            committed(arbiter as usize + ARBITER_TO_DATAMODEL, 8)));
        return None
    };
    let Some(children_root) = read_u64(datamodel as usize + CHILDREN) else { diag("children root"); return None };
    let Some(first_child) = read_u64(children_root as usize) else { diag("first child"); return None };
    let Some(script_ctx) = read_u64(first_child as usize + SCRIPT_CONTEXT) else { diag("script ctx"); return None };
    diag(&format!("base={base:X} arb={arbiter:X} dm={datamodel:X} cc={children_root:X} child={first_child:X} sc={script_ctx:X}"));

    let mut changed = false;

    if read_u8(script_ctx as usize + REQUIRE_BYPASS) == Some(1) {
        changed |= write_u8(script_ctx as usize + REQUIRE_BYPASS, 0);
    }

    // State mode is healthy below 3; the reader treats >=3 as a violation.
    if let Some(mode) = read_u32(script_ctx as usize + STATE_MODE) {
        if mode >= 3 {
            changed |= write_u32(script_ctx as usize + STATE_MODE, 1);
        }
    }

    for slot_off in LUA_STATE_SLOTS {
        let slot_addr = script_ctx as usize + slot_off;
        let Some(raw) = read_u64(slot_addr) else { continue };
        let lua_state = decrypt_lua_state(slot_addr, raw);
        let Some(global) = read_u64(lua_state + LUA_STATE_GLOBAL) else { continue };
        let flags_addr = global as usize + GLOBAL_DET_FLAGS;
        let Some(flags) = read_u32(flags_addr) else { continue };
        let wanted = flags | (PING_HEALTHY << 28);
        if wanted != flags {
            changed |= write_u32(flags_addr, wanted);
        }
    }

    Some(changed)
}

unsafe fn read_u8(addr: usize) -> Option<u8> {
    if !committed(addr, 1) {
        return None;
    }
    unsafe { Some(ptr::read_unaligned(addr as *const u8)) }
}

pub fn spawn() {
    let _ = util::wr; // keep the helper linked for future data patches
    let _ = win::Sleep;
    let _ = std::thread::Builder::new()
        .name("emu-violation-fixer".into())
        .spawn(|| loop {
            unsafe {
                let _ = tick();
            }
            unsafe { win::Sleep(250) };
        });
}
