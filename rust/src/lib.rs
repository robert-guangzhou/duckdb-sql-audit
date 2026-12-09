// sql_audit: Rust core engine
// v2.0: NATS publishing via nats_rw bridge (replaces raw TCP client)

#![allow(non_camel_case_types)]

mod engine;
mod chain;
mod sink_local;
mod sink_bridge;
mod ffi_guard;

pub use chain::{AuditChain, ChainKey};
pub use engine::{AuditEngine, EngineConfig};
pub use sink_local::{LocalSink, SinkConfig, RetentionPolicy};
pub use sink_bridge::BridgeSink;

use crate::ffi_guard::{guarded, PANICS};
use std::sync::atomic::{AtomicI64, AtomicBool, Ordering};
use std::sync::OnceLock;
use std::thread;
use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SqlAuditVerdict {
    Pass = 0,
    Reject = 1,
    Degraded = 2,
}

static CAPTURED: AtomicI64 = AtomicI64::new(0);
static DROPPED: AtomicI64 = AtomicI64::new(0);
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static ENGINE: OnceLock<AuditEngine> = OnceLock::new();
const QUEUE_CAPACITY: usize = 8192;
// pub(crate): the engine's verify path waits for this queue to drain before
// reading records, so verification reflects every accepted record (CI
// sqllogictest race, 2026-12-09).
pub(crate) static CHANNEL: OnceLock<(Sender<engine::CaptureMsg>, Receiver<engine::CaptureMsg>)> = OnceLock::new();

// Every extern "C" entry below runs through `guarded`: a panic is counted
// (sql_audit_get_panics), logged and returned as the entry's default value
// instead of unwinding into DuckDB. Each default is what that entry already
// means by "engine not ready".

/// Safe C-buffer → &str (CRITICAL-fix F, da e845da2a/e992adab/774bf000):
/// NULL pointer, negative length or invalid UTF-8 → None. The previous
/// from_utf8_unchecked + from_raw_parts calls were UB on contract
/// violations; the sole caller is our own C++ glue, so None is a
/// defense-in-depth path, not an expected one.
unsafe fn ffi_str<'a>(p: *const u8, l: i64) -> Option<&'a str> {
    if p.is_null() || l < 0 || l > (1 << 30) { return None; }
    let sl = std::slice::from_raw_parts(p, l as usize);
    std::str::from_utf8(sl).ok()
}

#[no_mangle]
pub extern "C" fn sql_audit_init() -> i32 {
    guarded(-1, "sql_audit_init", || {
        // Single-entrant init (CRITICAL-fix G, da ac109c04): the old
        // load-check-store sequence let two concurrent LOADs both spawn a
        // consumer thread on the same channel. swap() claims the init slot;
        // a failed init releases it again.
        if INITIALIZED.swap(true, Ordering::SeqCst) { return 0; }
        let ok = (|| {
            let (tx, rx) = bounded(QUEUE_CAPACITY);
            CHANNEL.set((tx, rx)).ok()?;
            let engine = AuditEngine::new(EngineConfig::default()).ok()?;
            ENGINE.set(engine).ok()?;
            let recv = CHANNEL.get().map(|(_, rx)| rx.clone()).unwrap();
            let eng = ENGINE.get().map(|e| e.clone_handle()).unwrap();
            thread::spawn(move || { engine::consumer_loop(recv, &eng); });
            Some(())
        })();
        match ok {
            Some(()) => 0,
            None => { INITIALIZED.store(false, Ordering::SeqCst); -1 }
        }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_shutdown() {
    guarded((), "sql_audit_shutdown", || {
        // Deliberate no-op (CRITICAL-fix H, da fe8cfbdc): resetting
        // INITIALIZED here used to allow a re-init that stacked a SECOND
        // consumer thread while the first kept running (nothing ever
        // stopped it). Initialization is process-lifetime-once by design;
        // the consumer thread and channel live until process exit. No C++
        // call site exists today.
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_capture(query_data: *const u8, query_len: i64) -> SqlAuditVerdict {
    guarded(SqlAuditVerdict::Degraded, "sql_audit_capture", || {
        if !INITIALIZED.load(Ordering::SeqCst) { return SqlAuditVerdict::Pass; }
        // Test hook (acceptance 5: panic containment): env-gated, panics
        // INSIDE the guard so the C boundary is never crossed.
        if std::env::var("SQL_AUDIT_INJECT_PANIC").as_deref() == Ok("1") {
            panic!("injected: capture path");
        }
        // CRITICAL-fix F: bytes are not required to be UTF-8, but the buffer
        // must be a real buffer — reject NULL/negative before slicing.
        if query_data.is_null() || query_len < 0 { return SqlAuditVerdict::Degraded; }
        let slice = unsafe { std::slice::from_raw_parts(query_data, query_len as usize) };
        let msg = engine::CaptureMsg::new(slice);
        if let Some((tx, _)) = CHANNEL.get() {
            match tx.try_send(msg) {
                Ok(()) => { CAPTURED.fetch_add(1, Ordering::SeqCst); }
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    DROPPED.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        SqlAuditVerdict::Pass
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_captured() -> i64 {
    guarded(0, "sql_audit_get_captured", || CAPTURED.load(Ordering::SeqCst))
}
#[no_mangle]
pub extern "C" fn sql_audit_get_dropped() -> i64 {
    guarded(0, "sql_audit_get_dropped", || DROPPED.load(Ordering::SeqCst))
}
#[no_mangle]
pub extern "C" fn sql_audit_get_pending() -> i64 {
    guarded(0, "sql_audit_get_pending", || {
        CHANNEL.get().map(|(_, rx)| rx.len() as i64).unwrap_or(0)
    })
}
#[no_mangle]
pub extern "C" fn sql_audit_flush(timeout_ms: i64) -> i32 {
    guarded(-1, "sql_audit_flush", || {
        // L7: honor the timeout — drain the capture queue (10ms polling) until
        // empty or deadline, then sync the sink.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.max(0) as u64);
        while std::time::Instant::now() < deadline {
            let pending = CHANNEL.get().map(|(_, rx)| rx.len() as i64).unwrap_or(0);
            if pending == 0 { break; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if let Some(eng) = ENGINE.get() { eng.flush(timeout_ms) } else { 0 }
    })
}
#[no_mangle]
pub extern "C" fn sql_audit_set_path(path: *const u8, path_len: i64) -> i32 {
    guarded(-1, "sql_audit_set_path", || {
        let Some(path_str) = (unsafe { ffi_str(path, path_len) }) else { return -1 };
        if let Some(eng) = ENGINE.get() { eng.set_output_dir(path_str) } else { -1 }
    })
}

// Phase 2b config
#[no_mangle]
pub extern "C" fn sql_audit_set_max_file_mb(mb: i64) -> i32 {
    guarded(-1, "sql_audit_set_max_file_mb", || {
        if let Some(eng) = ENGINE.get() { eng.set_max_file_mb(mb as u64); 0 } else { -1 }
    })
}
#[no_mangle]
pub extern "C" fn sql_audit_set_retention_files(count: i64) -> i32 {
    guarded(-1, "sql_audit_set_retention_files", || {
        if let Some(eng) = ENGINE.get() { eng.set_retention_files(count as usize); 0 } else { -1 }
    })
}
#[no_mangle]
pub extern "C" fn sql_audit_set_retention_policy(halt: i32) -> i32 {
    guarded(-1, "sql_audit_set_retention_policy", || {
        if let Some(eng) = ENGINE.get() {
            let policy = if halt != 0 { RetentionPolicy::Halt } else { RetentionPolicy::Prune };
            eng.set_retention_policy(policy); 0
        } else { -1 }
    })
}

// v2.0: NATS config (bridge mode — no direct URL, use nats_rw secret)
#[no_mangle]
pub extern "C" fn sql_audit_set_nats_subject(subject: *const u8, subject_len: i64) -> i32 {
    guarded(-1, "sql_audit_set_nats_subject", || {
        let Some(subj_str) = (unsafe { ffi_str(subject, subject_len) }) else { return -1 };
        if let Some(eng) = ENGINE.get() { eng.set_nats_subject(subj_str); 0 } else { -1 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_set_mode(mode: *const u8, mode_len: i64) -> i32 {
    guarded(-1, "sql_audit_set_mode", || {
        let Some(mode_str) = (unsafe { ffi_str(mode, mode_len) }) else { return -1 };
        if let Some(eng) = ENGINE.get() { eng.set_mode(mode_str); 0 } else { -1 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_nats_published() -> i64 {
    guarded(0, "sql_audit_get_nats_published", || {
        if let Some(eng) = ENGINE.get() { eng.nats_published() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_nats_errors() -> i64 {
    guarded(0, "sql_audit_get_nats_errors", || {
        if let Some(eng) = ENGINE.get() { eng.nats_errors() } else { 0 }
    })
}

// Verify + misc
#[no_mangle]
pub extern "C" fn sql_audit_verify(out_head: *mut u8, head_len: i64,
                                   window_start: *mut i64, disk_total: *mut i64) -> i64 {
    guarded(-2, "sql_audit_verify", || {
        if let Some(eng) = ENGINE.get() {
            let head_buf = if !out_head.is_null() && head_len > 0 {
                Some(unsafe { std::slice::from_raw_parts_mut(out_head, head_len as usize) })
            } else { None };
            let ws = if !window_start.is_null() {
                Some(unsafe { &mut *window_start })
            } else { None };
            let dt = if !disk_total.is_null() {
                Some(unsafe { &mut *disk_total })
            } else { None };
            eng.verify_chain(head_buf, ws, dt)
        } else { -2 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_verify_conn(out_head: *mut u8, head_len: i64,
                                        window_start: *mut i64, disk_total: *mut i64) -> i64 {
    guarded(-2, "sql_audit_verify_conn", || {
        if let Some(eng) = ENGINE.get() {
            let head_buf = if !out_head.is_null() && head_len > 0 {
                Some(unsafe { std::slice::from_raw_parts_mut(out_head, head_len as usize) })
            } else { None };
            let ws = if !window_start.is_null() { Some(unsafe { &mut *window_start }) } else { None };
            let dt = if !disk_total.is_null() { Some(unsafe { &mut *disk_total }) } else { None };
            eng.verify_chain_conn(head_buf, ws, dt)
        } else { -2 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_set_conn_retention_files(count: i64) {
    guarded((), "sql_audit_set_conn_retention_files", || {
        if count >= 0 {
            if let Some(eng) = ENGINE.get() { eng.set_conn_retention_files(count as usize); }
        }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_set_conn_retention_policy(halt: i32) {
    guarded((), "sql_audit_set_conn_retention_policy", || {
        if let Some(eng) = ENGINE.get() { eng.set_conn_retention_policy(halt != 0); }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_record_count() -> i64 {
    guarded(0, "sql_audit_get_record_count", || {
        if let Some(eng) = ENGINE.get() { eng.record_count() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_conn_series_records() -> i64 {
    guarded(0, "sql_audit_get_conn_series_records", || {
        if let Some(eng) = ENGINE.get() { eng.conn_series_records() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_conn_file_count() -> i64 {
    guarded(0, "sql_audit_get_conn_file_count", || {
        if let Some(eng) = ENGINE.get() { eng.conn_file_count() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_conn_halted() -> i32 {
    guarded(0, "sql_audit_get_conn_halted", || {
        if let Some(eng) = ENGINE.get() { if eng.conn_is_halted() { 1 } else { 0 } } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_file_count() -> i64 {
    guarded(0, "sql_audit_get_file_count", || {
        if let Some(eng) = ENGINE.get() { eng.file_count() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_halted() -> i32 {
    guarded(0, "sql_audit_get_halted", || {
        if let Some(eng) = ENGINE.get() {
            if eng.is_halted() { 1 } else { 0 }
        } else { 0 }
    })
}

// Phase 4: Connection records + quack attribution (+ C04 reason, r28)
#[no_mangle]
pub extern "C" fn sql_audit_conn_open(conn_id: *const u8, conn_len: i64,
                                         token: *const u8, token_len: i64,
                                         authn_result: *const u8, result_len: i64,
                                         reason: *const u8, reason_len: i64) -> i32 {
    guarded(-1, "sql_audit_conn_open", || {
        // CRITICAL-fix F: invalid buffers are skipped with a warning — a
        // record built from garbage would be worse than no record.
        let bufs = unsafe {
            (ffi_str(conn_id, conn_len), ffi_str(token, token_len),
             ffi_str(authn_result, result_len), ffi_str(reason, reason_len))
        };
        let (Some(cid), Some(tok), Some(res), Some(rsn)) = bufs else {
            crate::warnln!("sql_audit: conn_open rejected invalid FFI string args");
            return 0;
        };
        if let Some(eng) = ENGINE.get() {
            eng.conn_open(cid, tok, res, rsn);
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_capture_stmt(conn_id: *const u8, conn_len: i64,
                                            query: *const u8, query_len: i64) -> i32 {
    guarded(-1, "sql_audit_capture_stmt", || {
        // CRITICAL-fix F: query is raw BYTES (no UTF-8 requirement); both
        // buffers must still be real buffers.
        if conn_id.is_null() || conn_len < 0 || query.is_null() || query_len < 0 {
            crate::warnln!("sql_audit: capture_stmt rejected invalid FFI buffers");
            return 0;
        }
        let Some(cid) = (unsafe { ffi_str(conn_id, conn_len) }) else {
            crate::warnln!("sql_audit: capture_stmt rejected invalid conn_id UTF-8");
            return 0;
        };
        let q = unsafe { std::slice::from_raw_parts(query, query_len as usize) };
        if let Some(eng) = ENGINE.get() {
            eng.capture_with_conn(cid, q);
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_conn_count() -> i64 {
    guarded(0, "sql_audit_get_conn_count", || {
        if let Some(eng) = ENGINE.get() { eng.conn_count() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_conn_reject_count() -> i64 {
    guarded(0, "sql_audit_get_conn_reject_count", || {
        if let Some(eng) = ENGINE.get() { eng.conn_reject_count() } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_get_hook_state() -> i32 {
    guarded(0, "sql_audit_get_hook_state", || {
        // Honest minimal state from the Rust side: engine up or not.
        // Richer 3-state (strict_ok/registered/hooked) is computed in C++
        // where the STRICT SetOption result and override invocations live.
        if INITIALIZED.load(Ordering::SeqCst) { 1 } else { 0 }
    })
}

// P4-3: auto-rechain support
#[no_mangle]
pub extern "C" fn sql_audit_sys_event(event_type: *const u8, type_len: i64,
                                      detail: *const u8, detail_len: i64) -> i32 {
    guarded(-1, "sql_audit_sys_event", || {
        let bufs = unsafe { (ffi_str(event_type, type_len), ffi_str(detail, detail_len)) };
        let (Some(et), Some(dt)) = bufs else {
            crate::warnln!("sql_audit: sys_event rejected invalid FFI string args");
            return 0;
        };
        if let Some(eng) = ENGINE.get() {
            eng.sys_event(et, dt);
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_conn_reject_add() -> i32 {
    guarded(-1, "sql_audit_conn_reject_add", || {
        if let Some(eng) = ENGINE.get() { eng.conn_reject(); 0 } else { -1 }
    })
}

// LOW-fix batch (r24)
#[no_mangle]
pub extern "C" fn sql_audit_set_key_file(path: *const u8, path_len: i64) -> i32 {
    guarded(-1, "sql_audit_set_key_file", || {
        let Some(p) = (unsafe { ffi_str(path, path_len) }) else { return -1 };
        if let Some(eng) = ENGINE.get() { eng.set_key_file(p) } else { -1 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_set_nats_confirm(on: i32) -> i32 {
    guarded(-1, "sql_audit_set_nats_confirm", || {
        if let Some(eng) = ENGINE.get() { eng.set_nats_confirm(on != 0); 0 } else { -1 }
    })
}

// v2.0: bridge secret name (replaces six-param auth)
#[no_mangle]
pub extern "C" fn sql_audit_set_nats_secret_bridge(secret_name: *const u8, name_len: i64) -> i32 {
    guarded(-1, "sql_audit_set_nats_secret_bridge", || {
        // CRITICAL-fix F (da 9bd90d16's replacement path): NULL+0 stays the
        // documented "clear" form; a non-empty buffer must be valid UTF-8
        // and a sane length.
        let sn = unsafe {
            if secret_name.is_null() || name_len == 0 { String::new() }
            else {
                match ffi_str(secret_name, name_len) {
                    Some(s) => s.to_string(),
                    None => return -1,
                }
            }
        };
        if let Some(eng) = ENGINE.get() { eng.set_nats_secret_bridge(&sn) } else { -1 }
    })
}

#[no_mangle]
pub extern "C" fn sql_audit_set_disk_free_pct(pct: i64) -> i32 {
    guarded(-1, "sql_audit_set_disk_free_pct", || {
        if let Some(eng) = ENGINE.get() { eng.set_disk_free_pct(pct); 0 } else { -1 }
    })
}

/// Check disk free space on the audit dir (returns pct free, or -1 on error)
#[no_mangle]
pub extern "C" fn sql_audit_get_disk_free_pct() -> i64 {
    guarded(-1, "sql_audit_get_disk_free_pct", || {
        if let Some(eng) = ENGINE.get() {
            match eng.get_disk_free_pct() {
                Some(p) => p as i64,
                None => -1,
            }
        } else { -1 }
    })
}

/// Panics contained at the FFI boundary or in the consumer thread since load
/// (0 in a healthy process); exposed as the `panics` column of sql_audit_health().
#[no_mangle]
pub extern "C" fn sql_audit_get_panics() -> i64 {
    guarded(PANICS.load(Ordering::SeqCst), "sql_audit_get_panics", || PANICS.load(Ordering::SeqCst))
}
