#![allow(dead_code)]
// Compile-time defaults plus per-process runtime overrides. HKCU wins over
// process environment because UAC elevation drops the caller's environment.
// Key: HKCU\Software\Emu4080, DWORD values named after the flags below.
// Env fallback: EMU_DEBUG_LOG, EMU_ROTATE_HWID, EMU_TLS_ENABLE,
// EMU_MUX_WRITE, EMU_VIOLATION_ENABLE. Values: 0/1, false/true.

use crate::win;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

pub const RAND_HWID: bool = true;
pub const RAND_ID: bool = true;
pub const LOAD_MODULE: bool = true;
pub const STEALTH: bool = true;
pub const MUX_WRITE: bool = false;
pub const SSL_WRITE_EX: u32 = 0;

pub const DEBUG_LOG: bool = false;
pub const ROTATE_HWID: bool = true;
pub const TLS_ENABLE: bool = true;
pub const VIOLATION_ENABLE: bool = true;

pub const MODULE_DLL: &[u16] = &[
    0x006D, 0x006F, 0x0064, 0x0075, 0x006C, 0x0065, 0x002E, 0x0064, 0x006C, 0x006C, 0x0000,
];

const BIT_DEBUG: u32 = 1 << 0;
const BIT_ROTATE: u32 = 1 << 1;
const BIT_TLS: u32 = 1 << 2;
const BIT_MUX: u32 = 1 << 3;
const BIT_VIOLATION: u32 = 1 << 4;

const DEFAULT_BITS: u32 = 0
    | if DEBUG_LOG { BIT_DEBUG } else { 0 }
    | if ROTATE_HWID { BIT_ROTATE } else { 0 }
    | if TLS_ENABLE { BIT_TLS } else { 0 }
    | if MUX_WRITE { BIT_MUX } else { 0 }
    | if VIOLATION_ENABLE { BIT_VIOLATION } else { 0 };

static BITS: AtomicU32 = AtomicU32::new(DEFAULT_BITS);
static INIT: Once = Once::new();

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn parse_bool(buf: &[u16], len: usize) -> Option<bool> {
    if len == 0 || len > buf.len() {
        return None;
    }
    let text = String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase();
    match text.as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn env_bool(name: &str) -> Option<bool> {
    let name = wide(name);
    let mut buf = [0u16; 16];
    let len = unsafe {
        win::GetEnvironmentVariableW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32)
    };
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    parse_bool(&buf, len as usize)
}

fn reg_bool(value: &str) -> Option<bool> {
    let sub_key = wide("Software\\Emu4080");
    let value = wide(value);
    let mut key = 0usize;
    if unsafe {
        win::RegOpenKeyExW(
            win::HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            0,
            win::KEY_READ,
            &mut key,
        )
    } != 0
    {
        return None;
    }
    let mut data = 0u32;
    let mut kind = 0u32;
    let mut len = 4u32;
    let ok = unsafe {
        win::RegQueryValueExW(
            key,
            value.as_ptr(),
            ptr::null_mut(),
            &mut kind,
            &mut data as *mut u32 as *mut u8,
            &mut len,
        )
    };
    unsafe { win::RegCloseKey(key) };
    if ok == 0 && len >= 4 {
        Some(data != 0)
    } else {
        None
    }
}

fn bit(name: &str, env: &str, mask: u32, bits: u32) -> u32 {
    let value = reg_bool(name).or_else(|| env_bool(env));
    match value {
        Some(true) => bits | mask,
        Some(false) => bits & !mask,
        None => bits,
    }
}

pub fn init() {
    INIT.call_once(|| {
        let mut bits = DEFAULT_BITS;
        bits = bit("DebugLog", "EMU_DEBUG_LOG", BIT_DEBUG, bits);
        bits = bit("RotateHwid", "EMU_ROTATE_HWID", BIT_ROTATE, bits);
        bits = bit("TlsEnable", "EMU_TLS_ENABLE", BIT_TLS, bits);
        bits = bit("MuxWrite", "EMU_MUX_WRITE", BIT_MUX, bits);
        bits = bit("ViolationEnable", "EMU_VIOLATION_ENABLE", BIT_VIOLATION, bits);
        BITS.store(bits, Ordering::Release);
    });
}

fn on(mask: u32) -> bool {
    (BITS.load(Ordering::Acquire) & mask) != 0
}

pub fn debug_log() -> bool {
    on(BIT_DEBUG)
}

pub fn rotate_hwid() -> bool {
    on(BIT_ROTATE)
}

pub fn tls_enable() -> bool {
    on(BIT_TLS)
}

pub fn mux_write() -> bool {
    on(BIT_MUX)
}

pub fn violation_enable() -> bool {
    on(BIT_VIOLATION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_bool_parser_accepts_the_written_forms() {
        let one = [b'1' as u16, b'\0' as u16];
        let zero = [b'0' as u16, b'\0' as u16];
        let yes: Vec<u16> = "TRUE".encode_utf16().collect();
        let no: Vec<u16> = "off".encode_utf16().collect();
        assert_eq!(parse_bool(&one, 1), Some(true));
        assert_eq!(parse_bool(&zero, 1), Some(false));
        assert_eq!(parse_bool(&yes, yes.len()), Some(true));
        assert_eq!(parse_bool(&no, no.len()), Some(false));
        assert_eq!(parse_bool(&one, 0), None);
    }

    #[test]
    fn defaults_match_the_compile_time_flags() {
        assert_eq!(DEFAULT_BITS & BIT_DEBUG != 0, DEBUG_LOG);
        assert_eq!(DEFAULT_BITS & BIT_ROTATE != 0, ROTATE_HWID);
        assert_eq!(DEFAULT_BITS & BIT_TLS != 0, TLS_ENABLE);
        assert_eq!(DEFAULT_BITS & BIT_MUX != 0, MUX_WRITE);
        assert_eq!(DEFAULT_BITS & BIT_VIOLATION != 0, VIOLATION_ENABLE);
    }
}
