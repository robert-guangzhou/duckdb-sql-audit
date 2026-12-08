//! Bridge sink: publishes audit messages via the nats_rw extension
//! (replaces the hand-written raw TCP NatsSink).
//!
//! State machine:
//!   Connected → normal publish (via nats_rw through C++ bridge FFI)
//!   Degraded  → engine writes local fallback + 30s retry to recover
//!
//! Oversize payloads (> NATS max_payload) are transparently segmented into
//! SQLASEG1 binary frames (ported from sink_nats.rs; nats_rw's async-nats
//! does NOT auto-segment — an oversize publish fails and would push the
//! sink into Degraded, blocking every following record for the cooldown).

use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::ffi_guard::lock_ok;

// C++ bridge FFI (implemented in sql_audit_bridge.cpp). One subject per
// call; payloads are length-explicit hex strings rebuilt via unhex().
// Under `cargo test` the C++ side is absent, so local stubs link instead —
// unit tests only exercise the pure frame builder, never the FFI path.
#[cfg(not(test))]
extern "C" {
    fn sql_audit_bridge_publish(
        subject: *const std::os::raw::c_char,
        payloads: *const *const u8,
        payload_lens: *const i64,
        count: i64,
        secret_name: *const std::os::raw::c_char,
        confirm: i32,
        timeout_sec: u32,
        err_buf: *mut std::os::raw::c_char,
        err_len: i64,
    ) -> i32;
    fn sql_audit_bridge_probe_function() -> i32;
    fn sql_audit_bridge_try_load_nats_rw() -> i32;
}

#[cfg(test)]
fn sql_audit_bridge_publish(
    _subject: *const std::os::raw::c_char, _payloads: *const *const u8,
    _payload_lens: *const i64, _count: i64,
    _secret_name: *const std::os::raw::c_char, _confirm: i32,
    _timeout_sec: u32, _err_buf: *mut std::os::raw::c_char, _err_len: i64,
) -> i32 { -1 }
#[cfg(test)]
fn sql_audit_bridge_probe_function() -> i32 { -1 }
#[cfg(test)]
fn sql_audit_bridge_try_load_nats_rw() -> i32 { -1 }

const BRIDGE_TIMEOUT_SEC: u32 = 30;
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

// --- SQLASEG1 segmentation (same wire format as v1.x sink_nats.rs) ---
// nats_rw does not expose the server's INFO.max_payload, so we assume the
// server default (1 MiB). Splitting earlier than strictly necessary on a
// larger-max_payload server is harmless; not splitting on a smaller one
// is not (publish fails), hence the conservative default.
const NATS_DEFAULT_MAX_PAYLOAD: usize = 1048576;
const SEG_THRESHOLD: usize = NATS_DEFAULT_MAX_PAYLOAD - 512;
const SEG_CHUNK: usize = 256 * 1024;
const SEG_MAGIC: &[u8; 8] = b"SQLASEG1";
const SEG_MAX_FRAMES: usize = 65535;

#[derive(Debug)]
pub enum BridgeState {
    Connected,
    Degraded {
        since: Instant,
        last_retry: Instant,
        local_fallback_count: u64,
    },
}

pub struct BridgeSink {
    pub state: Mutex<BridgeState>,
    pub published: AtomicI64,
    pub errors: AtomicI64,
    pub secret_name: String,
    pub confirm: bool,
    /// Counter for segmented-message stream ids (first sid = 1).
    stream_id: AtomicU32,
}

impl BridgeSink {
    pub fn new(secret_name: String, confirm: bool) -> Self {
        Self {
            state: Mutex::new(BridgeState::Connected),
            published: AtomicI64::new(0),
            errors: AtomicI64::new(0),
            secret_name,
            confirm,
            stream_id: AtomicU32::new(0),
        }
    }

    /// State machine entry: publish a batch (interface matches old NatsSink).
    /// Returns number successfully published (0 = all went to local fallback).
    pub fn publish_batch(&self, subjects: &[String], payloads: &[String]) -> usize {
        let mut state = lock_ok(&self.state);
        match &mut *state {
            BridgeState::Connected => {
                match self.publish_all(subjects, payloads) {
                    Ok(count) => count,
                    Err(e) => {
                        crate::warnln!("sql_audit: NATS degraded ({}), falling back to local", e);
                        self.errors.fetch_add(1, Ordering::SeqCst);
                        *state = BridgeState::Degraded {
                            since: Instant::now(),
                            last_retry: Instant::now(),
                            local_fallback_count: 0,
                        };
                        0 // caller (engine) writes local fallback
                    }
                }
            }
            BridgeState::Degraded { last_retry, local_fallback_count, .. } => {
                *local_fallback_count += payloads.len() as u64;
                // Retry recovery at intervals
                if last_retry.elapsed() >= RETRY_INTERVAL {
                    *last_retry = Instant::now();
                    drop(state); // release lock before retry
                    if self.try_recover() {
                        crate::warnln!("sql_audit: NATS bridge recovered");
                        *lock_ok(&self.state) = BridgeState::Connected;
                    }
                }
                0 // degraded: local fallback
            }
        }
    }

    /// Publish every (subject, payload), segmenting oversize payloads into
    /// SQLASEG1 frames. Returns logical records published; Err only for
    /// bridge/connection failures (→ Degraded). A record that cannot be
    /// segmented (> SEG_MAX_FRAMES, ~16 GiB) is skipped with an error
    /// counter bump but does NOT degrade the sink — oversize is a per-record
    /// problem and must not cascade onto subsequent records.
    fn publish_all(&self, subjects: &[String], payloads: &[String]) -> Result<usize, String> {
        let mut published = 0usize;
        for (subj, payload) in subjects.iter().zip(payloads.iter()) {
            if payload.len() > SEG_THRESHOLD {
                let frames = match self.build_frames(payload) {
                    Some(f) => f,
                    None => {
                        self.errors.fetch_add(1, Ordering::SeqCst);
                        crate::warnln!(
                            "sql_audit NATS: payload {} bytes needs > {} segments, skipping record",
                            payload.len(), SEG_MAX_FRAMES
                        );
                        continue; // not published, no Degraded
                    }
                };
                // All frames of one logical message in a single FFI call.
                let frame_refs: Vec<&[u8]> = frames.iter().map(|f| f.as_slice()).collect();
                let sent = self.bridge_publish_raw(subj, &frame_refs)?;
                if sent == frames.len() {
                    self.published.fetch_add(1, Ordering::SeqCst);
                    published += 1;
                }
            } else {
                let sent = self.bridge_publish_raw(subj, &[payload.as_bytes()])?;
                if sent == 1 {
                    self.published.fetch_add(1, Ordering::SeqCst);
                    published += 1;
                }
            }
        }
        Ok(published)
    }

    /// Split an oversize payload into SQLASEG1 frames:
    ///   "SQLASEG1" | stream_id u32 BE | idx u16 BE (1-based) | total u16 BE | chunk bytes
    /// Subscribers without SEG support keep receiving normal messages
    /// untouched; SEG-aware subscribers (tools/sql_audit_sub.py) reassemble
    /// by (stream_id, idx). None if the payload needs more than 65535 frames.
    fn build_frames(&self, payload: &str) -> Option<Vec<Vec<u8>>> {
        let chunk = SEG_CHUNK.min(SEG_THRESHOLD).max(1024);
        let bytes = payload.as_bytes();
        let total = (bytes.len() + chunk - 1) / chunk;
        if total == 0 || total > SEG_MAX_FRAMES {
            return None;
        }
        let sid = self.stream_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let mut frames = Vec::with_capacity(total);
        for idx in 0..total {
            let s = idx * chunk;
            let e = ((idx + 1) * chunk).min(bytes.len());
            let mut frame = Vec::with_capacity(SEG_MAGIC.len() + 8 + (e - s));
            frame.extend_from_slice(SEG_MAGIC);
            frame.extend_from_slice(&sid.to_be_bytes());
            frame.extend_from_slice(&((idx as u16 + 1).to_be_bytes()));
            frame.extend_from_slice(&(total as u16).to_be_bytes());
            frame.extend_from_slice(&bytes[s..e]);
            frames.push(frame);
        }
        Some(frames)
    }

    /// Internal: call the C++ bridge FFI with raw byte payloads (length-
    /// explicit; binary frames contain NULs so C strings are unusable).
    /// C++ hex-encodes each payload into an unhex('...') literal — the ONLY
    /// encoding layer (a Rust-side pre-encode would double it: proven on the
    /// wire, payloads arrived as ASCII hex text).
    fn bridge_publish_raw(&self, subject: &str, payloads: &[&[u8]]) -> Result<usize, String> {
        let count = payloads.len();
        if count == 0 { return Ok(0); }
        let subj_c = CString::new(subject.to_string())
            .map_err(|_| "subject contains NUL".to_string())?;
        let payload_ptrs: Vec<*const u8> =
            payloads.iter().map(|p| p.as_ptr()).collect();
        let payload_lens: Vec<i64> =
            payloads.iter().map(|p| p.len() as i64).collect();
        let secret = CString::new(self.secret_name.clone())
            .map_err(|_| "secret_name contains NUL".to_string())?;
        let mut err_buf = vec![0u8; 1024];

        let rc = unsafe {
            sql_audit_bridge_publish(
                subj_c.as_ptr(),
                payload_ptrs.as_ptr(),
                payload_lens.as_ptr(),
                count as i64,
                secret.as_ptr(),
                if self.confirm { 1 } else { 0 },
                BRIDGE_TIMEOUT_SEC,
                err_buf.as_mut_ptr() as *mut std::os::raw::c_char,
                err_buf.len() as i64,
            )
        };

        if rc >= 0 {
            Ok(rc as usize)
        } else {
            let msg = unsafe {
                CStr::from_ptr(err_buf.as_ptr() as *const std::os::raw::c_char)
                    .to_string_lossy().into_owned()
            };
            Err(msg)
        }
    }

    /// Internal: probe + try to load nats_rw
    fn try_recover(&self) -> bool {
        unsafe {
            // First check if the function is already available
            if sql_audit_bridge_probe_function() == 0 {
                return true;
            }
            // Try to auto-load nats_rw
            sql_audit_bridge_try_load_nats_rw() == 0
        }
    }

    // === Compatible interface with old NatsSink ===

    pub fn publish(&self, subject: &str, payload: &str) -> bool {
        self.publish_batch(&[subject.to_string()], &[payload.to_string()]) > 0
    }

    pub fn publish_anchor(&self, anchor_subject: &str, chain_head: &str, seq: u64) -> bool {
        let anchor = format!(
            r#"{{"type":"anchor","chain_head":"{}","seq":{}}}"#,
            chain_head, seq
        );
        self.publish(anchor_subject, &anchor)
    }

    pub fn is_connected(&self) -> bool {
        matches!(&*lock_ok(&self.state), BridgeState::Connected)
    }

    pub fn get_published(&self) -> i64 {
        self.published.load(Ordering::SeqCst)
    }

    pub fn get_errors(&self) -> i64 {
        self.errors.load(Ordering::SeqCst)
    }

    pub fn get_degraded_fallback_count(&self) -> u64 {
        match &*lock_ok(&self.state) {
            BridgeState::Degraded { local_fallback_count, .. } => *local_fallback_count,
            BridgeState::Connected => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SQLASEG1 wire contract (must match tools/sql_audit_sub.py and v1.x):
    /// "SQLASEG1" | stream_id u32 BE | idx u16 BE (1-based) | total u16 BE | chunk
    #[test]
    fn frames_match_wire_format() {
        let sink = BridgeSink::new("s".into(), false);
        let payload = "x".repeat(2_100_000);
        let frames = sink.build_frames(&payload).expect("segmentable");
        assert_eq!(frames.len(), 9, "2.1MB / 256KB chunks -> 9 frames");
        assert_eq!(frames[0].len(), 8 + 4 + 2 + 2 + SEG_CHUNK);
        assert_eq!(&frames[0][..8], b"SQLASEG1");
        assert_eq!(&frames[0][8..12], &1u32.to_be_bytes(), "first sid = 1");
        assert_eq!(&frames[0][12..14], &1u16.to_be_bytes(), "idx 1-based");
        assert_eq!(&frames[0][14..16], &9u16.to_be_bytes(), "total frames");
        // chunk sizes: 8 full + 1 remainder; reassembly == original payload
        let mut reassembled = Vec::new();
        for (i, f) in frames.iter().enumerate() {
            let expect = if i + 1 < frames.len() { SEG_CHUNK } else { payload.len() - SEG_CHUNK * 8 };
            assert_eq!(f.len() - 16, expect, "chunk {} size", i);
            assert_eq!(&f[12..14], &((i + 1) as u16).to_be_bytes());
            reassembled.extend_from_slice(&f[16..]);
        }
        assert_eq!(reassembled.len(), payload.len());
        assert!(reassembled.starts_with(b"xxxx"));
    }

    /// sid increments per segmented message; >65535 frames is rejected.
    #[test]
    fn stream_ids_advance_and_oversize_rejected() {
        let sink = BridgeSink::new("s".into(), false);
        let p1 = "a".repeat(SEG_CHUNK * 2 + 10);
        let f1 = sink.build_frames(&p1).unwrap();
        let f2 = sink.build_frames(&p1).unwrap();
        assert_eq!(&f1[0][8..12], &1u32.to_be_bytes());
        assert_eq!(&f2[0][8..12], &2u32.to_be_bytes(), "sid advances");
        // 65536 frames needs > 16 GiB — simulate by capping: total > SEG_MAX_FRAMES
        // is unreachable with real memory, so assert the guard arithmetic instead.
        let total_for = |n: usize| (n + SEG_CHUNK - 1) / SEG_CHUNK;
        assert!(total_for(SEG_CHUNK * SEG_MAX_FRAMES) <= SEG_MAX_FRAMES);
        assert!(total_for(SEG_CHUNK * SEG_MAX_FRAMES + 1) > SEG_MAX_FRAMES);
        assert!(sink.build_frames("").is_none(), "empty payload not segmentable");
    }
}
