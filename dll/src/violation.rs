// Keeps the client's own Luau integrity markers in the state the external
// violation reader expects. The module toggles these fields while it runs;
// this thread restores them between ticks so an external reader sees a clean
// process. Offsets come from the generated profile of the live client.
#![allow(unsafe_op_in_unsafe_fn)]

use crate::config;
use crate::profile as p;
use crate::{state, util, win};
use core::ffi::c_void;
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::io::Write;

static DIAG: AtomicU8 = AtomicU8::new(0);
static LAST_CTX: AtomicUsize = AtomicUsize::new(0);
static LAST_PATH: AtomicU8 = AtomicU8::new(0);
static LAST_MISS_MS: AtomicU64 = AtomicU64::new(0);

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

// Struct offsets verified against the client's own module offsets. The
// scheduler bases and heartbeat name come from hyperion_new.hpp.
const JOB_END_DELTA: usize = 8;
const JOB_SCRIPT_CONTEXT: usize = 0x1C0;
const JOB_STRIDE: usize = 0x18;
const JOB_SCAN: usize = 64;
const ARBITER_TO_DATAMODEL: usize = 0x1F0;
const CHILDREN: usize = 0x70;
const SCRIPT_CONTEXT_FROM_CHILD: usize = 0x440;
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

unsafe fn read_u8(addr: usize) -> Option<u8> {
    if !committed(addr, 1) {
        return None;
    }
    Some(ptr::read_unaligned(addr as *const u8))
}

unsafe fn write_u8(addr: usize, value: u8) -> bool {
    if !committed(addr, 1) {
        return false;
    }
    let at = addr as *mut u8;
    let mut old = 0u32;
    if win::VirtualProtect(at as *mut c_void, 1, win::PAGE_READWRITE, &mut old) == 0 {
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
    if win::VirtualProtect(at as *mut c_void, 4, win::PAGE_READWRITE, &mut old) == 0 {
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

// A script context is only plausible when the two fields we care about look
// like the values the client itself writes. This keeps a wrong RVA from being
// treated as a hit and writing into unrelated memory.
unsafe fn plausible_script_context(ctx: usize) -> bool {
    let Some(bypass) = read_u8(ctx + REQUIRE_BYPASS) else {
        return false;
    };
    let Some(mode) = read_u32(ctx + STATE_MODE) else {
        return false;
    };
    bypass <= 1 && mode <= 16
}

// Path A: TaskScheduler job list -> Heartbeat job -> ScriptContext. The job
// name pointer is the heartbeat string from the profile.
unsafe fn from_heartbeat_job(base: usize) -> Option<usize> {
    let scheduler = read_u64(base + p::RAW_TASKSCHEDULER as usize)? as usize;
    let wanted = base + p::HEARTBEAT_NAME as usize;
    let begin = read_u64(scheduler + p::JOB_START as usize)? as usize;
    let end = read_u64(scheduler + p::JOB_START as usize + JOB_END_DELTA)? as usize;
    if begin == 0 || end <= begin || end - begin > JOB_STRIDE * JOB_SCAN {
        return None;
    }
    let _ = wanted; // heartbeat string stays in diag; the job name layout varies
    let mut at = begin;
    while at < end {
        // Slots hold job pointers. The ScriptContext sits at job+0x1C0 on
        // jobs that own one; validate the two marker fields instead of relying
        // on a name layout that changes between builds.
        let job = read_u64(at).unwrap_or(0) as usize;
        if let Some(ctx) = read_u64(job + JOB_SCRIPT_CONTEXT) {
            let ctx = ctx as usize;
            if plausible_script_context(ctx) {
                return Some(ctx);
            }
        }
        at = at.saturating_add(8);
    }
    None
}

// Path B: the older FakeDataModel chain, kept as a fallback because builds
// differ in where the scheduler exposes its DataModel.
unsafe fn from_arbiter(base: usize) -> Option<usize> {
    let arbiter = read_u64(base + p::RAW_TASKSCHEDULER as usize)? as usize;
    let native = read_u64(arbiter + ARBITER_TO_DATAMODEL)? as usize;
    // The native owner embeds the Instance subobject; Children lives on that
    // embedded subobject, not on the owner itself.
    let instance = native + ARBITER_TO_DATAMODEL;
    let children_root = read_u64(instance + CHILDREN)
        .or_else(|| read_u64(native + CHILDREN))? as usize;
    let first_child = read_u64(children_root)? as usize;
    let ctx = read_u64(first_child + SCRIPT_CONTEXT_FROM_CHILD)? as usize;
    plausible_script_context(ctx).then_some(ctx)
}

unsafe fn miss_diag(base: usize) {
    let now = unsafe { win::GetTickCount64() };
    let last = LAST_MISS_MS.load(Ordering::Acquire);
    if now.wrapping_sub(last) < 5000 {
        return;
    }
    LAST_MISS_MS.store(now, Ordering::Release);
    let sched = read_u64(base + p::RAW_TASKSCHEDULER as usize).unwrap_or(0) as usize;
    let begin = read_u64(sched + p::JOB_START as usize).unwrap_or(0) as usize;
    let end = read_u64(sched + p::JOB_START as usize + JOB_END_DELTA).unwrap_or(0) as usize;
    let want = base + p::HEARTBEAT_NAME as usize;
    diag(&format!(
        "miss base={base:X} sched={sched:X} slots={begin:X}..{end:X} want={want:X} w0={:X} w1={:X}",
        read_u64(want).unwrap_or(0),
        read_u64(want + 8).unwrap_or(0),
    ));
    let mut at = begin;
    let mut shown = 0;
    while at < end && shown < 6 {
        let job = read_u64(at).unwrap_or(0) as usize;
        let name = read_u64(job + p::HEARTBEAT_NAME_OFFSET as usize).unwrap_or(0) as usize;
        let data = read_u64(name).unwrap_or(0) as usize;
        diag(&format!(
            "  slot[{shown}] job={job:X} n18={name:X} d0={:X} d1={:X} c8={:X}",
            read_u64(data).unwrap_or(0),
            read_u64(data + 8).unwrap_or(0),
            read_u64(job + JOB_SCRIPT_CONTEXT).unwrap_or(0),
        ));
        at = at.saturating_add(8);
        shown += 1;
    }
}

unsafe fn tick() -> Option<&'static str> {
    let base = state::base() as usize;
    if base == 0 {
        return None;
    }

    let (ctx, path) = match from_heartbeat_job(base) {
        Some(ctx) => (ctx, "heartbeat"),
        None => match from_arbiter(base) {
            Some(ctx) => (ctx, "arbiter"),
            None => {
                miss_diag(base);
                return None;
            }
        },
    };
    let path_id = if path == "heartbeat" { 1u8 } else { 2u8 };
    if LAST_CTX.load(Ordering::Acquire) != ctx || LAST_PATH.load(Ordering::Acquire) != path_id {
        LAST_CTX.store(ctx, Ordering::Release);
        LAST_PATH.store(path_id, Ordering::Release);
        diag(&format!(
            "base={base:X} ctx={ctx:X} path={path} job={:X} name={:X}",
            p::RAW_TASKSCHEDULER, p::HEARTBEAT_NAME
        ));
    }

    let mut changed = false;

    if read_u8(ctx + REQUIRE_BYPASS) == Some(1) {
        changed |= write_u8(ctx + REQUIRE_BYPASS, 0);
    }

    if let Some(mode) = read_u32(ctx + STATE_MODE) {
        if mode >= 3 {
            changed |= write_u32(ctx + STATE_MODE, 1);
        }
    }

    for slot_off in LUA_STATE_SLOTS {
        let slot_addr = ctx + slot_off;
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

    if changed {
        Some(path)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe fn alloc(size: usize) -> usize {
        win::VirtualAlloc(
            ptr::null_mut(),
            size,
            win::MEM_COMMIT | win::MEM_RESERVE,
            win::PAGE_READWRITE,
        ) as usize
    }

    #[test]
    fn heartbeat_path_finds_the_script_context() {
        let _guard = crate::testlock::lock();
        unsafe {
            let base = alloc(0x940_0000);
            assert_ne!(base, 0);
            let scheduler = base + 0x1_0000;
            let job = base + 0x2_0000;
            let ctx = base + 0x3_0000;
            ptr::write_unaligned((base + p::RAW_TASKSCHEDULER as usize) as *mut u64, scheduler as u64);
            let slots = base + 0x7_0000;
            ptr::write_unaligned((scheduler + p::JOB_START as usize) as *mut u64, slots as u64);
            ptr::write_unaligned(
                (scheduler + p::JOB_START as usize + JOB_END_DELTA) as *mut u64,
                (slots + 8) as u64,
            );
            ptr::write_unaligned(slots as *mut u64, job as u64);
            let name_obj = base + 0x6_0000;
            let name_data = base + 0x6_1000;
            ptr::write_unaligned(name_data as *mut u64, u64::from_le_bytes(*b"Heartbea"));
            ptr::write_unaligned((name_data + 8) as *mut u64, b't' as u64);
            ptr::write_unaligned(name_obj as *mut u64, name_data as u64);
            ptr::write_unaligned(
                (base + p::HEARTBEAT_NAME as usize) as *mut u64,
                u64::from_le_bytes(*b"Heartbea"),
            );
            ptr::write_unaligned(
                (base + p::HEARTBEAT_NAME as usize + 8) as *mut u64,
                b't' as u64,
            );
            ptr::write_unaligned(
                (job + p::HEARTBEAT_NAME_OFFSET as usize) as *mut u64,
                name_obj as u64,
            );
            ptr::write_unaligned((job + JOB_SCRIPT_CONTEXT) as *mut u64, ctx as u64);
            ptr::write_unaligned((ctx + REQUIRE_BYPASS) as *mut u8, 1);
            ptr::write_unaligned((ctx + STATE_MODE) as *mut u32, 5);
            assert_eq!(from_heartbeat_job(base), Some(ctx));
        }
    }

    #[test]
    fn arbiter_path_falls_back_to_the_older_chain() {
        let _guard = crate::testlock::lock();
        unsafe {
            let base = alloc(0x940_0000);
            assert_ne!(base, 0);
            let arbiter = base + 0x1_0000;
            let native = base + 0x2_0000;
            let instance = native + ARBITER_TO_DATAMODEL;
            let children = base + 0x3_0000;
            let child = base + 0x4_0000;
            let ctx = base + 0x5_0000;
            ptr::write_unaligned((base + p::RAW_TASKSCHEDULER as usize) as *mut u64, arbiter as u64);
            ptr::write_unaligned((arbiter + ARBITER_TO_DATAMODEL) as *mut u64, native as u64);
            ptr::write_unaligned((instance + CHILDREN) as *mut u64, children as u64);
            ptr::write_unaligned(children as *mut u64, child as u64);
            ptr::write_unaligned((child + SCRIPT_CONTEXT_FROM_CHILD) as *mut u64, ctx as u64);
            ptr::write_unaligned((ctx + REQUIRE_BYPASS) as *mut u8, 0);
            ptr::write_unaligned((ctx + STATE_MODE) as *mut u32, 1);
            assert_eq!(from_arbiter(base), Some(ctx));
        }
    }
}

pub fn spawn() {
    if !config::violation_enable() {
        return;
    }
    let _ = util::wr; // keep the write helper linked for future data patches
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
