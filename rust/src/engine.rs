use crate::chain::{AuditChain, sha256_hex};
use crate::sink_local::{LocalSink, SinkConfig, RetentionPolicy};
use crate::sink_bridge::BridgeSink;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use crossbeam_channel::Receiver;

pub struct CaptureMsg {
    pub query: Vec<u8>,
    pub ts_ms: i64,
}

impl CaptureMsg {
    pub fn new(query: &[u8]) -> Self {
        Self { query: query.to_vec(), ts_ms: now_ms() }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum AuditMode { Local, Nats, Both, Off }

#[derive(Clone)]
pub struct EngineConfig {
    pub output_dir: String,
    pub max_file_mb: u64,
    pub retention_files: usize,
    pub retention_policy: RetentionPolicy,
    pub principal: String,
    pub nats_subject: String,
    pub mode: AuditMode,
    /// Externalized chain key (L1): when set, HMAC key lives OUTSIDE the
    /// audit dir (different mount / vault export). Deployment-time option —
    /// runtime rotation is not supported (old records would stop verifying).
    pub key_file: Option<String>,
    /// NATS publish confirmation (L3): passed to nats_rw's confirm param.
    pub nats_confirm: bool,
    /// nats_rw secret name (v2.0: replaces nats_url + six-param auth)
    pub nats_secret_name: Option<String>,
    /// CONN series (C-series) independent retention: conn-*.jsonl files are
    /// pruned/halted by their OWN budget, never by the audit-* series'.
    pub conn_retention_files: usize,
    pub conn_retention_policy: RetentionPolicy,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            // HOME is usually unset on Windows - fall back to USERPROFILE so the
            // audit dir does not land in the filesystem root.
            output_dir: format!("{}/.duckdb/sql_audit",
                std::env::var("HOME")
                    .or_else(|_| std::env::var("USERPROFILE"))
                    .unwrap_or_default()),
            max_file_mb: 64, retention_files: 32,
            retention_policy: RetentionPolicy::Prune,
            principal: String::new(),
            nats_subject: "sqlaudit.test".to_string(),
            mode: AuditMode::Local,
            key_file: None,
            nats_confirm: false,
            nats_secret_name: None,
            conn_retention_files: 32,
            conn_retention_policy: RetentionPolicy::Prune,
        }
    }
}

pub struct AuditEngine {
    config: Arc<Mutex<EngineConfig>>,
    /// S-series (STMT/SYS): audit-*.jsonl, <subject>, .anchor
    chain: Arc<Mutex<Option<AuditChain>>>,
    sink: Arc<Mutex<Option<LocalSink>>>,
    /// C-series (CONN): conn-*.jsonl, <subject>.conn, .conn.anchor —
    /// separate chain (same key), separate files, independent retention.
    conn_chain: Arc<Mutex<Option<AuditChain>>>,
    conn_sink: Arc<Mutex<Option<LocalSink>>>,
    nats_sink: Arc<Mutex<Option<BridgeSink>>>,
    record_count: Arc<Mutex<u64>>,
    conn_record_count: Arc<Mutex<u64>>,
    anchor_counter: Arc<Mutex<u64>>,
    conn_anchor_counter: Arc<Mutex<u64>>,
    /// Global seq shared by BOTH series: each chain's prev_hash closes
    /// within itself, while seq stays a global timeline (a CONN record's
    /// seq locates it among all records). Gaps inside one series are by
    /// design; verify enforces per-series strict monotonicity + chain
    /// linkage instead of +1 continuity.
    seq_counter: Arc<Mutex<u64>>,
    conn_counter: Arc<Mutex<u64>>,
    conn_reject_counter: Arc<Mutex<u64>>,
    /// Disk watermark guard: stop writing below this pct free (None=off)
    disk_free_pct: Arc<Mutex<Option<i64>>>,
}

impl AuditEngine {
    pub fn new(config: EngineConfig) -> Result<Self, String> {
        let dir = std::path::PathBuf::from(&config.output_dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("create dir: {}", e))?;
        // Resume the chain from existing records — a fresh process on the
        // default dir must continue the existing chain, not restart at seq 0
        // (proven broken: every new session forked the chain, 2026-11-13).
        let sink_probe = LocalSink::new(SinkConfig {
            dir: dir.clone(), max_file_mb: config.max_file_mb,
            retention_files: config.retention_files, retention_policy: config.retention_policy,
            prefix: "audit-",
        })?;
        let (resume_seq, resume_prev) = resume_point(&sink_probe);
        let chain = new_chain(&config, &dir, resume_seq, resume_prev)?;
        let sink = sink_probe;
        let count = sink.existing_record_count();
        let conn_sink_probe = LocalSink::new(SinkConfig {
            dir: dir.clone(), max_file_mb: config.max_file_mb,
            retention_files: config.conn_retention_files, retention_policy: config.conn_retention_policy,
            prefix: "conn-",
        })?;
        let (c_resume_seq, c_resume_prev) = resume_point(&conn_sink_probe);
        let conn_chain = new_chain(&config, &dir, c_resume_seq, c_resume_prev)?;
        let conn_count = conn_sink_probe.existing_record_count();
        let seq_start = resume_seq.max(c_resume_seq);
        // BridgeSink: NATS publishing via nats_rw extension (no direct connection)
        let bridge_sink = if config.nats_secret_name.is_some() {
            let sn = config.nats_secret_name.clone().unwrap_or_default();
            Some(BridgeSink::new(sn, config.nats_confirm))
        } else { None };
        Ok(Self {
            config: Arc::new(Mutex::new(config)),
            chain: Arc::new(Mutex::new(Some(chain))),
            sink: Arc::new(Mutex::new(Some(sink))),
            nats_sink: Arc::new(Mutex::new(bridge_sink)),
            conn_chain: Arc::new(Mutex::new(Some(conn_chain))),
            conn_sink: Arc::new(Mutex::new(Some(conn_sink_probe))),
            record_count: Arc::new(Mutex::new(count)),
            conn_record_count: Arc::new(Mutex::new(conn_count)),
            anchor_counter: Arc::new(Mutex::new(0)),
            conn_anchor_counter: Arc::new(Mutex::new(0)),
            seq_counter: Arc::new(Mutex::new(seq_start)),
            conn_counter: Arc::new(Mutex::new(0)),
            conn_reject_counter: Arc::new(Mutex::new(0)),
            disk_free_pct: Arc::new(Mutex::new(None)),
        })
    }

    pub fn clone_handle(&self) -> Self {
        Self {
            config: self.config.clone(), chain: self.chain.clone(),
            sink: self.sink.clone(), nats_sink: self.nats_sink.clone(),
            conn_chain: self.conn_chain.clone(), conn_sink: self.conn_sink.clone(),
            record_count: self.record_count.clone(), conn_record_count: self.conn_record_count.clone(),
            anchor_counter: self.anchor_counter.clone(), conn_anchor_counter: self.conn_anchor_counter.clone(),
            seq_counter: self.seq_counter.clone(),
            conn_counter: self.conn_counter.clone(), conn_reject_counter: self.conn_reject_counter.clone(),
            disk_free_pct: self.disk_free_pct.clone(),
        }
    }

    pub fn set_output_dir(&self, path: &str) -> i32 {
        let dir = std::path::PathBuf::from(path);
        if let Err(_) = std::fs::create_dir_all(&dir) { return -1; }
        let (mb, rf, rp, crf, crp, cfg_snap) = {
            let cfg = self.config.lock().unwrap();
            (cfg.max_file_mb, cfg.retention_files, cfg.retention_policy.clone(),
             cfg.conn_retention_files, cfg.conn_retention_policy.clone(), cfg.clone())
        };
        // Series re-init, one series at a time (no cross-series nested
        // locking; per-series order chain→sink→flock matches emit_at).
        // R3 invariant per series: engine locks held => our own consumer
        // cannot append between LocalSink::new's torn-tail truncate and the
        // swap; the flock serializes against OTHER PROCESSES.
        let mut max_tail: u64 = 0;
        // --- S series ---
        {
            let mut chain_g = self.chain.lock().unwrap();
            let mut sink_g = self.sink.lock().unwrap();
            let _dlock = crate::sink_local::DirLock::acquire(&dir);
            match LocalSink::new(SinkConfig { dir: dir.clone(), max_file_mb: mb,
                                              retention_files: rf, retention_policy: rp,
                                              prefix: "audit-" }) {
                Ok(sk) => {
                    let (rs, rp2) = resume_point(&sk);
                    max_tail = max_tail.max(rs);
                    match new_chain(&cfg_snap, &dir, rs, rp2) {
                        Ok(ch) => {
                            let c = sk.existing_record_count();
                            *chain_g = Some(ch);
                            *sink_g = Some(sk);
                            // re-apply the disk watermark guard after the swap
                            let dfg = *self.disk_free_pct.lock().unwrap();
                            if let Some(sk2) = sink_g.as_mut() { sk2.set_disk_free_pct(dfg); }
                            *self.record_count.lock().unwrap() = c;
                        }
                        Err(e) => { eprintln!("sql_audit: S-series chain init failed: {}", e); return -1; }
                    }
                }
                Err(e) => { eprintln!("sql_audit: S-series sink init failed: {}", e); return -1; },
            }
        }
        // --- C series ---
        {
            let mut chain_g = self.conn_chain.lock().unwrap();
            let mut sink_g = self.conn_sink.lock().unwrap();
            let _dlock = crate::sink_local::DirLock::acquire(&dir);
            match LocalSink::new(SinkConfig { dir: dir.clone(), max_file_mb: mb,
                                              retention_files: crf, retention_policy: crp,
                                              prefix: "conn-" }) {
                Ok(sk) => {
                    let (rs, rp2) = resume_point(&sk);
                    max_tail = max_tail.max(rs);
                    match new_chain(&cfg_snap, &dir, rs, rp2) {
                        Ok(ch) => {
                            let c = sk.existing_record_count();
                            *chain_g = Some(ch);
                            *sink_g = Some(sk);
                            // disk guard applies to both sinks
                            let dfg = *self.disk_free_pct.lock().unwrap();
                            if let Some(sk2) = sink_g.as_mut() { sk2.set_disk_free_pct(dfg); }
                            *self.conn_record_count.lock().unwrap() = c;
                        }
                        Err(e) => { eprintln!("sql_audit: C-series chain init failed: {}", e); return -1; }
                    }
                }
                Err(e) => { eprintln!("sql_audit: C-series sink init failed: {}", e); return -1; },
            }
        }
        // Global seq ADOPTS the highest tail (cross-process advances) but
        // never moves backward — in-flight records must not reuse numbers.
        {
            let mut sc = self.seq_counter.lock().unwrap();
            if *sc < max_tail { *sc = max_tail; }
        }
        eprintln!("sql_audit: path switched to {} (seq->{})", dir.display(), max_tail);
        0
    }

    pub fn set_max_file_mb(&self, mb: u64) {
        // rotation size is shared by BOTH series (only retention differs)
        if let Some(s) = self.sink.lock().unwrap().as_mut() { s.set_max_file_mb(mb); }
        if let Some(s) = self.conn_sink.lock().unwrap().as_mut() { s.set_max_file_mb(mb); }
    }
    pub fn set_retention_files(&self, c: usize) {
        if let Some(s) = self.sink.lock().unwrap().as_mut() { s.set_retention_files(c); }
    }
    pub fn set_retention_policy(&self, p: RetentionPolicy) {
        if let Some(s) = self.sink.lock().unwrap().as_mut() { s.set_retention_policy(p); }
    }
    pub fn set_nats_subject(&self, s: &str) {
        // The subject is used in the bridge SQL; whitespace/CRLF would allow
        // injection. Reject and keep the previous subject.
        if s.chars().any(|c| c.is_whitespace()) {
            eprintln!("sql_audit: invalid nats subject (whitespace/CRLF rejected): {:?}", s);
            return;
        }
        self.config.lock().unwrap().nats_subject = s.to_string();
    }

    /// Externalized chain key (L1). Takes effect for chain construction on
    /// the next path switch / engine init; runtime key rotation is NOT
    /// supported (records signed by the old key would fail verify).
    pub fn set_key_file(&self, path: &str) -> i32 {
        if path.is_empty() {
            self.config.lock().unwrap().key_file = None;
            return 0;
        }
        let pb = std::path::Path::new(path);
        match crate::chain::ChainKey::load_or_create_at(pb) {
            Ok(_) => {
                self.config.lock().unwrap().key_file = Some(path.to_string());
                0
            }
            Err(e) => {
                eprintln!("sql_audit: key file error: {}", e);
                -1
            }
        }
    }

    /// NATS publish confirmation (L3): passed to nats_rw's confirm param.
    pub fn set_nats_confirm(&self, on: bool) {
        self.config.lock().unwrap().nats_confirm = on;
        // BridgeSink's confirm is read at publish time from the field —
        // need &mut to update it; reconnect_bridge recreates with new value
        self.reconnect_bridge();
    }
    pub fn set_mode(&self, mode: &str) {
        let m = match mode {
            "nats" => AuditMode::Nats, "both" => AuditMode::Both, "off" => AuditMode::Off,
            _ => AuditMode::Local,
        };
        let needs_nats = (m == AuditMode::Nats) || (m == AuditMode::Both);
        self.config.lock().unwrap().mode = m;
        if needs_nats && self.nats_sink.lock().unwrap().is_none() { self.reconnect_bridge(); }
    }

    /// Set the nats_rw secret name for the bridge (replaces set_nats_auth).
    pub fn set_nats_secret_bridge(&self, secret_name: &str) -> i32 {
        self.config.lock().unwrap().nats_secret_name = Some(secret_name.to_string());
        self.reconnect_bridge();
        0
    }

    fn reconnect_bridge(&self) {
        let (confirm, secret) = {
            let cfg = self.config.lock().unwrap();
            (cfg.nats_confirm, cfg.nats_secret_name.clone().unwrap_or_default())
        };
        // Drop old bridge sink and create fresh (actual NATS connection
        // is managed by nats_rw, not by us)
        *self.nats_sink.lock().unwrap() = Some(BridgeSink::new(secret, confirm));
    }

    pub fn nats_published(&self) -> i64 {
        self.nats_sink.lock().unwrap().as_ref().map(|n| n.get_published()).unwrap_or(0)
    }
    pub fn nats_errors(&self) -> i64 {
        self.nats_sink.lock().unwrap().as_ref().map(|n| n.get_errors()).unwrap_or(0)
    }
    pub fn is_halted(&self) -> bool {
        self.sink.lock().unwrap().as_ref().map(|s| s.is_halted()).unwrap_or(false)
    }
    pub fn file_count(&self) -> i64 {
        self.sink.lock().unwrap().as_ref().map(|s| s.file_count()).unwrap_or(0)
    }
    pub fn flush(&self, _: i64) -> i32 {
        if let Some(s) = self.sink.lock().unwrap().as_ref() { s.flush(); }
        0
    }
    pub fn record_count(&self) -> i64 { *self.record_count.lock().unwrap() as i64 }

    pub fn verify_chain(&self, head_out: Option<&mut [u8]>,
                        window_start_out: Option<&mut i64>,
                        disk_total_out: Option<&mut i64>) -> i64 {
        self.verify_series("audit-", head_out, window_start_out, disk_total_out)
    }

    /// C-series (CONN) verify: walks conn-*.jsonl and checks the CONN chain
    /// independently — pruning audit-* files must never affect this result
    /// and vice versa.
    pub fn verify_chain_conn(&self, head_out: Option<&mut [u8]>,
                             window_start_out: Option<&mut i64>,
                             disk_total_out: Option<&mut i64>) -> i64 {
        self.verify_series("conn-", head_out, window_start_out, disk_total_out)
    }

    fn verify_series(&self, prefix: &str, head_out: Option<&mut [u8]>,
                     mut window_start_out: Option<&mut i64>,
                     disk_total_out: Option<&mut i64>) -> i64 {
        // Short locks only (emit_atomic holds chain→sink nested; never nest
        // them the other way here, and never read files under a lock — a
        // multi-GB verify must not stall the consumer thread).
        let dir = {
            let sink_g = self.sink.lock().unwrap();
            match sink_g.as_ref() { Some(s) => s.dir().to_path_buf(), None => return -2 }
        };
        let ckb = {
            let chain_g = self.chain.lock().unwrap();
            match chain_g.as_ref() { Some(c) => c.key_bytes(), None => return -2 }
        };
        // Key source follows the engine config (externalized key, L1).
        let key_path = self.config.lock().unwrap().key_file.clone();
        let dk = match resolve_key(&dir, key_path.as_deref()) { Ok(k) => k, Err(_) => return -2 };
        if dk.key_bytes() != ckb { return -1; }
        let records = {
            let mut attempt = match crate::sink_local::LocalSink::read_records_in_dir_prefixed(&dir, prefix) {
                Ok(r) => r, Err(_) => return -2,
            };
            // A listed file vanished mid-walk (prune racing verify): re-read
            // once so the policy-pruned prefix converges to a clean window.
            // A gap that survives a stable re-read is a real deletion.
            if attempt.1 > 0 {
                attempt = match crate::sink_local::LocalSink::read_records_in_dir_prefixed(&dir, prefix) {
                    Ok(r) => r, Err(_) => return -2,
                };
            }
            attempt.0
        };
        if let Some(o) = disk_total_out { *o = records.len() as i64; }
        // verify_entry is a pure function of the key, so a fresh chain (seq 0)
        // verifies stored entries without touching live chain state.
        let chain = match new_chain(&self.config.lock().unwrap().clone(), &dir, 0, None) {
            Ok(c) => c, Err(_) => return -2,
        };
        // Segment-head semantics: under retention prune the oldest files are
        // deleted by policy, so the first RETAINED record has no verifiable
        // predecessor. Its own prev_hash is trusted for its HMAC check and
        // exposed via window_start so an unexpected head gap is visible.
        let mut prev: Option<String> = None;
        let mut last_seq: Option<u64> = None;
        let mut ws_set = false;
        for rec in &records {
            let seq = rec.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
            let ts = rec.get("ts_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let rt = rec.get("record_type").and_then(|v| v.as_str()).unwrap_or("");
            let pr = rec.get("principal").and_then(|v| v.as_str()).unwrap_or("");
            let vd = rec.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
            let eh = rec.get("entry_hmac").and_then(|v| v.as_str()).unwrap_or("");
            let sp = rec.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("");
            // seq STRICT MONOTONICITY within the series: the global seq is
            // shared with the other series (gaps by design), so +1
            // continuity no longer holds; a non-increasing seq is a
            // replay/dup and breaks the timeline. Pure deletions are caught
            // by the prev_hash linkage below.
            if let Some(ls) = last_seq {
                if seq <= ls { return seq as i64; }
            }
            if let Some(expected) = &prev {
                if sp != expected.as_str() { return seq as i64; }
            }
            let effective_prev = prev.clone().unwrap_or_else(|| sp.to_string());
            if !ws_set {
                if let Some(o) = window_start_out.as_deref_mut() { *o = seq as i64; }
                ws_set = true;
            }
            if rt == "CONN" {
                // CONN record: hash field is token_fp (no query)
                let tf = rec.get("token_fp").and_then(|v| v.as_str()).unwrap_or("");
                if !chain.verify_entry(seq, ts, rt, pr, vd, tf, &effective_prev, eh) { return seq as i64; }
                // C06 secondary check: sub integrity (r13 pattern, same as
                // STMT.query_sha256). Invariant: any stored sub is within
                // the 256-BYTE budget; untruncated subs recompute their
                // hash, truncated ones cannot (original text unavailable).
                if let Some(sha) = rec.get("sub_sha256").and_then(|v| v.as_str()) {
                    let sv = rec.get("sub").and_then(|v| v.as_str());
                    let trunc = rec.get("sub_truncated").and_then(|v| v.as_bool()).unwrap_or(false);
                    match (sv, trunc) {
                        (Some(s), false) => {
                            if s.len() > 256 || sha256_hex(s.as_bytes()) != sha { return seq as i64; }
                        }
                        (Some(s), true) => {
                            if s.len() > 256 { return seq as i64; }
                        }
                        (None, _) => { /* sub absent: sha must be absent too */ }
                    }
                }
            } else if rt == "SYS" {
                // SYS record: hash field is detail_sha256, verify detail text
                let dsha = rec.get("detail_sha256").and_then(|v| v.as_str()).unwrap_or("");
                if !chain.verify_entry(seq, ts, rt, pr, vd, dsha, &effective_prev, eh) { return seq as i64; }
                let ad = rec.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                if sha256_hex(ad.as_bytes()) != dsha { return seq as i64; }
            } else {
                // STMT record: hash field is query_sha256, verify query content
                let qs = rec.get("query_sha256").and_then(|v| v.as_str()).unwrap_or("");
                if !chain.verify_entry(seq, ts, rt, pr, vd, qs, &effective_prev, eh) { return seq as i64; }
                let aq = rec.get("query").and_then(|v| v.as_str()).unwrap_or("");
                if sha256_hex(aq.as_bytes()) != qs { return seq as i64; }
            }
            prev = Some(eh.to_string());
            last_seq = Some(seq);
        }
        if let Some(buf) = head_out {
            let h = prev.unwrap_or_else(|| "0".repeat(64));
            let hb = h.as_bytes();
            let l = buf.len().min(hb.len());
            buf[..l].copy_from_slice(&hb[..l]);
        }
        0
    }

    /// Atomically: build the chain entry and append it to the LOCAL sink.
    /// The chain advance and the disk append happen under one chain→sink
    /// lock span; if the sink rejects the record (halt policy) the chain is
    /// rolled back — otherwise records written after a halt release would
    /// carry a prev_hash pointing at a ghost entry that never hit disk
    /// (verified broken: first_bad=305, 2026-11-13).
    /// NATS publish (fire-and-forget) happens after, without the chain lock.
    /// Returns true when the record reached the local sink (or, in nats-only
    /// mode, was queued to NATS).
    fn emit_at<F>(&self, conn: bool, ts: i64, record_type: &str, verdict: &str,
                   hash_field: &str, mk_record: F) -> bool
    where F: FnOnce(u64, String, String) -> serde_json::Value {
        let (mode, subj, principal) = {
            let cfg = self.config.lock().unwrap();
            (cfg.mode.clone(), cfg.nats_subject.clone(), cfg.principal.clone())
        };
        if mode == AuditMode::Off { return false; }
        let (chain_arc, sink_arc, counter_arc) = if conn {
            (self.conn_chain.clone(), self.conn_sink.clone(), self.conn_record_count.clone())
        } else {
            (self.chain.clone(), self.sink.clone(), self.record_count.clone())
        };
        let prefix: &str = if conn { "conn-" } else { "audit-" };
        let subj = if conn { format!("{}.conn", subj) } else { subj };

        if mode == AuditMode::Nats {
            // nats-only via bridge: publish through nats_rw; if degraded,
            // fall back to local file so the record is never silently lost
            let line = {
                let mut chain_g = chain_arc.lock().unwrap();
                match chain_g.as_mut() {
                    Some(c) => {
                        let prev = c.chain_head().to_string();
                        let seq = self.next_seq(c.seq());
                        let (_, hmac) = c.seal_entry(seq, ts, record_type, &principal, verdict, hash_field);
                        serde_json::to_string(&mk_record(seq, prev, hmac)).unwrap_or_default()
                    }
                    None => return false,
                }
            };
            let bridge = self.nats_sink.lock().unwrap();
            let pub_count = bridge.as_ref()
                .map(|b| b.publish(&subj, &line))
                .unwrap_or(false);
            if !pub_count {
                // Degraded: write local fallback (fixes A1 silent data loss)
                let mut sink_g = sink_arc.lock().unwrap();
                if let Some(sk) = sink_g.as_mut() { sk.append(&line); }
                *counter_arc.lock().unwrap() += 1;
            }
            return true;
        }

        // Local / Both: chain advance + disk append must be atomic.
        // Cross-process: hold the dir flock across tail-rebase + build +
        // append so multiple OS processes sharing one audit dir keep the
        // chain linear instead of forking it. Lock order chain→sink→flock
        // matches set_output_dir.
        let (line, written) = {
            let mut chain_g = chain_arc.lock().unwrap();
            let c = match chain_g.as_mut() { Some(c) => c, None => return false };
            let mut sink_g = sink_arc.lock().unwrap();
            let dir = match sink_g.as_ref() { Some(sk) => sk.dir().to_path_buf(), None => return false };
            let dlock = crate::sink_local::DirLock::acquire(&dir);
            if let Some((tseq, thead)) = LocalSink::read_tail_prefixed(&dir, prefix) {
                let stale = tseq > c.seq() || (tseq == c.seq() && thead != c.chain_head());
                if stale {
                    c.rebase(tseq, thead);
                    // also follow the disk tail's FILE: another process may
                    // have rotated under us (records must land in the file
                    // the reader expects by name order)
                    if let Some(sk) = sink_g.as_mut() { sk.reopen_tail(); }
                }
            }
            let saved_seq = c.seq();
            let saved_head = c.chain_head().to_string();
            let prev = saved_head.clone();
            let seq = self.next_seq(c.seq());
            let (_, hmac) = c.seal_entry(seq, ts, record_type, &principal, verdict, hash_field);
            let record = mk_record(seq, prev, hmac);
            let line = serde_json::to_string(&record).unwrap_or_default();
            let ok = sink_g.as_mut().map(|sk| sk.append(&line)).unwrap_or(false);
            if !ok {
                if let Some(cc) = chain_g.as_mut() { cc.rollback(saved_seq, saved_head); }
                // global seq NOT rolled back: gaps are legal (shared counter);
                // the seal is undone by the chain rollback above.
            }
            drop(dlock);
            (line, ok)
        };
        if written {
            *counter_arc.lock().unwrap() += 1;
            if mode == AuditMode::Both {
                let bridge = self.nats_sink.lock().unwrap();
                if let Some(b) = bridge.as_ref() { b.publish(&subj, &line); }
            }
        }
        written
    }

    /// Compatibility name for the S-series path.
    fn emit_atomic<F>(&self, ts: i64, record_type: &str, verdict: &str,
                      hash_field: &str, mk_record: F) -> bool
    where F: FnOnce(u64, String, String) -> serde_json::Value {
        self.emit_at(false, ts, record_type, verdict, hash_field, mk_record)
    }

    /// Allocate the next global seq. `chain_seq` is the series chain's
    /// CURRENT seq (post-rebase) — the counter converges to it before
    /// allocating so a cross-process writer's advance (seen via the disk
    /// tail rebase) is adopted instead of collided with. The counter NEVER
    /// moves backward: resetting it to a fresh dir's tail reused numbers
    /// for in-flight records and leaked them across dirs (proven:
    /// A->B->A switch put old-dir records into B with seq 1..n).
    fn next_seq(&self, chain_seq: u64) -> u64 {
        let mut sc = self.seq_counter.lock().unwrap();
        if *sc < chain_seq { *sc = chain_seq; }
        *sc += 1;
        *sc
    }

    pub fn process_message(&self, msg: CaptureMsg) {
        let qs = sha256_hex(&msg.query);
        let qstr = String::from_utf8_lossy(&msg.query).to_string();
        let written = self.emit_atomic(msg.ts_ms, "STMT", "PASS", &qs, |seq, prev, hmac| {
            serde_json::json!({
                "seq": seq, "schema_ver": 6, "ts_ms": msg.ts_ms,
                "record_type": "STMT", "prev_hash": prev, "entry_hmac": hmac,
                "principal": self.config.lock().unwrap().principal,
                "verdict": "PASS", "query_sha256": qs,
                "query_len": msg.query.len(), "query": qstr,
            })
        });
        // Anchor (chain-head publication) — only when a record was actually
        // written and NATS output is active
        if written {
            let should = { let mut ac = self.anchor_counter.lock().unwrap(); *ac += 1; *ac % 100 == 0 };
            if should {
                let (mode, subj) = {
                    let cfg = self.config.lock().unwrap();
                    (cfg.mode.clone(), cfg.nats_subject.clone())
                };
                if mode == AuditMode::Nats || mode == AuditMode::Both {
                    let head = self.chain.lock().unwrap().as_ref().map(|c| c.chain_head().to_string()).unwrap_or_default();
                    let seq_now = self.chain.lock().unwrap().as_ref().map(|c| c.seq()).unwrap_or(0);
                    let anchor_subject = format!("{}.anchor", subj);
                    let bridge = self.nats_sink.lock().unwrap();
                    if let Some(b) = bridge.as_ref() { b.publish_anchor(&anchor_subject, &head, seq_now); }
                }
            }
        }
    }

    /// C04/C06/C07: rejected connections carry a reason classification and
    /// the client's self-reported identity (r13 semantics: sub/azp are
    /// UNVERIFIED echoes; the authoritative verdict is C03).
    /// reason: authoritative value from quack_oauth_audit_log (passed in);
    /// empty on reject -> local fallback via claims (expired / denied).
    pub fn conn_open(&self, conn_id: &str, token: &str, authn_result: &str, reason_in: &str) {
        let fp = crate::chain::sha256_hex(token.as_bytes())[..8].to_string();
        let ts = now_ms();
        let principal = self.config.lock().unwrap().principal.clone();

        // JWT claims decode (sub / azp / exp) — unverified echo, r13 C06/C07
        let mut sub: Option<String> = None;
        let mut azp: Option<String> = None;
        let mut expired = false;
        if let Some(claims) = decode_jwt_claims(token) {
            if let Some(s) = claims.get("sub").and_then(|v| v.as_str()) {
                sub = Some(s.to_string());
            }
            azp = claims.get("azp").and_then(|v| v.as_str()).map(|s| s.to_string())
                .or_else(|| claims.get("cid").and_then(|v| v.as_str()).map(|s| s.to_string()));
            if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64()) {
                expired = exp * 1000 < ts;
            }
        }
        // C06: sub cap 256 BYTES (attacker-controllable field, r13 boundary).
        // Truncate at a char boundary inside the byte budget — char-count
        // capping allowed 3-4x byte amplification via multi-byte subs.
        let mut sub_truncated = false;
        let mut sub_out: Option<String> = None;
        let mut sub_sha256: Option<String> = None;
        if let Some(s) = sub {
            sub_sha256 = Some(sha256_hex(s.as_bytes()));
            if s.len() > 256 {
                let mut budget = 0usize;
                let cut: String = s.chars().take_while(|c| {
                    if budget + c.len_utf8() <= 256 { budget += c.len_utf8(); true } else { false }
                }).collect();
                sub_out = Some(cut);
                sub_truncated = true;
            } else {
                sub_out = Some(s);
            }
        }
        // C02: rejection is a connection event of its own; C03 enum (impl
        // fact): ok | reject
        let event = if authn_result == "reject" { "conn_authn_reject" } else { "conn_open" };
        // C04 reason: authoritative or local fallback
        let reason = if authn_result != "reject" {
            String::new()
        } else if !reason_in.is_empty() {
            reason_in.to_string()
        } else if expired {
            "expired".to_string()
        } else {
            "denied".to_string()
        };

        let fp_ref = fp.clone();
        let written = self.emit_at(true, ts, "CONN", authn_result, &fp_ref, move |seq, prev, hmac| {
            serde_json::json!({
                "seq": seq, "schema_ver": 6, "ts_ms": ts,
                "record_type": "CONN", "prev_hash": prev, "entry_hmac": hmac,
                "principal": principal,
                "conn_id": conn_id, "event": event,
                "authn": authn_result, "verdict": authn_result, "token_fp": fp,
                "reason": reason,
                "sub": sub_out, "sub_truncated": sub_truncated,
                "sub_sha256": sub_sha256, "azp": azp,
            })
        });
        if written {
            *self.conn_counter.lock().unwrap() += 1;
            // C-series anchor: %100 of conn records, on <subject>.conn.anchor
            let should = { let mut ac = self.conn_anchor_counter.lock().unwrap(); *ac += 1; *ac % 100 == 0 };
            if should {
                let (mode, subj) = {
                    let cfg = self.config.lock().unwrap();
                    (cfg.mode.clone(), cfg.nats_subject.clone())
                };
                if mode == AuditMode::Nats || mode == AuditMode::Both {
                    let head = self.conn_chain.lock().unwrap().as_ref().map(|c| c.chain_head().to_string()).unwrap_or_default();
                    let seq_now = self.conn_chain.lock().unwrap().as_ref().map(|c| c.seq()).unwrap_or(0);
                    let anchor_subject = format!("{}.conn.anchor", subj);
                    let bridge = self.nats_sink.lock().unwrap();
                    if let Some(b) = bridge.as_ref() { b.publish_anchor(&anchor_subject, &head, seq_now); }
                }
            }
        }
    }

    pub fn capture_with_conn(&self, conn_id: &str, query: &[u8]) {
        let qs = sha256_hex(query);
        let qstr = String::from_utf8_lossy(query).to_string();
        let ts = now_ms(); // capture once: HMAC and stored ts_ms must match
        let _ = self.emit_atomic(ts, "STMT", "PASS", &qs, |seq, prev, hmac| {
            serde_json::json!({
                "seq": seq, "schema_ver": 6, "ts_ms": ts,
                "record_type": "STMT", "prev_hash": prev, "entry_hmac": hmac,
                "principal": self.config.lock().unwrap().principal,
                "verdict": "PASS", "query_sha256": qs,
                "query_len": query.len(), "query": qstr,
                "conn_id": conn_id,
            })
        });
    }

    /// C-series retention: independent of the S-series budget.
    pub fn set_conn_retention_files(&self, count: usize) {
        self.config.lock().unwrap().conn_retention_files = count;
        if let Some(sk) = self.conn_sink.lock().unwrap().as_mut() { sk.set_retention_files(count); }
    }
    pub fn set_conn_retention_policy(&self, halt: bool) {
        let pol = if halt { RetentionPolicy::Halt } else { RetentionPolicy::Prune };
        self.config.lock().unwrap().conn_retention_policy = pol;
        if let Some(sk) = self.conn_sink.lock().unwrap().as_mut() { sk.set_retention_policy(pol); }
    }
    pub fn conn_series_records(&self) -> i64 {
        self.conn_sink.lock().unwrap().as_ref().map(|sk| sk.existing_record_count() as i64).unwrap_or(0)
    }
    pub fn conn_file_count(&self) -> i64 {
        self.conn_sink.lock().unwrap().as_ref().map(|sk| sk.file_count()).unwrap_or(0)
    }
    pub fn conn_is_halted(&self) -> bool {
        self.conn_sink.lock().unwrap().as_ref().map(|sk| sk.is_halted()).unwrap_or(false)
    }
    pub fn conn_record_total(&self) -> i64 { *self.conn_record_count.lock().unwrap() as i64 }
    pub fn conn_count(&self) -> i64 { *self.conn_counter.lock().unwrap() as i64 }
    pub fn conn_reject_count(&self) -> i64 { *self.conn_reject_counter.lock().unwrap() as i64 }

    /// Disk watermark guard threshold (0 = disabled)
    pub fn set_disk_free_pct(&self, pct: i64) {
        let val = if pct == 0 { None } else { Some(pct) };
        *self.disk_free_pct.lock().unwrap() = val;
        // Propagate to the local sink (rotate() checks this field);
        // disabling the guard also releases a disk-guard halt
        {
            let mut sink_g = self.sink.lock().unwrap();
            if let Some(s) = sink_g.as_mut() {
                s.set_disk_free_pct(val);
                if val.is_none() { s.set_disk_guard_released(); }
            }
        }
        {
            let mut sink_g = self.conn_sink.lock().unwrap();
            if let Some(s) = sink_g.as_mut() {
                s.set_disk_free_pct(val);
                if val.is_none() { s.set_disk_guard_released(); }
            }
        }
    }

    /// Check free disk space percentage on the audit dir
    pub fn get_disk_free_pct(&self) -> Option<u64> {
        let dir = {
            let sink_g = self.sink.lock().unwrap();
            sink_g.as_ref().map(|s| s.dir().to_path_buf())?
        };
        disk_free_percent(&dir)
    }

    /// System event (hook takeover / rechain / config change): SYS record,
    /// hash field = sha256(detail) so the event text is tamper-covered.
    pub fn sys_event(&self, event_type: &str, detail: &str) {
        let ds = sha256_hex(detail.as_bytes());
        let ts = now_ms();
        let et = event_type.to_string();
        let dt = detail.to_string();
        let ds_ref = ds.clone();
        let principal = self.config.lock().unwrap().principal.clone();
        let _ = self.emit_atomic(ts, "SYS", "INFO", &ds_ref, move |seq, prev, hmac| {
            serde_json::json!({
                "seq": seq, "schema_ver": 6, "ts_ms": ts,
                "record_type": "SYS", "prev_hash": prev, "entry_hmac": hmac,
                "principal": principal,
                "verdict": "INFO", "event_type": et, "detail": dt, "detail_sha256": ds,
            })
        });
    }

    pub fn conn_reject(&self) { *self.conn_reject_counter.lock().unwrap() += 1; }
}

pub fn consumer_loop(rx: Receiver<CaptureMsg>, engine: &AuditEngine) {
    for msg in rx {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { engine.process_message(msg); }));
    }
    engine.flush(0);
}

/// Highest seq + last entry_hmac in a sink's existing records, for resuming
/// the chain on engine init and path switches (shared by both call sites).
fn resume_point(sink: &LocalSink) -> (u64, Option<String>) {
    match sink.read_all_records() {
        Ok(records) => {
            if let Some(last) = records.last() {
                let seq = last.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
                let prev = last.get("entry_hmac").and_then(|v| v.as_str())
                    .unwrap_or("").to_string();
                (seq, if prev.is_empty() { None } else { Some(prev) })
            } else { (0, None) }
        }
        Err(_) => (0, None)
    }
}

/// Build a chain using the configured key source (external file or the
/// audit dir's default chain.key).
fn new_chain(cfg: &EngineConfig, dir: &std::path::Path,
             resume_seq: u64, resume_prev: Option<String>) -> Result<AuditChain, String> {
    match &cfg.key_file {
        Some(kf) => {
            let kp = std::path::Path::new(kf);
            AuditChain::new_with_key(kp, resume_seq, resume_prev)
        }
        None => AuditChain::new(dir, resume_seq, resume_prev),
    }
}

/// Load the chain key from the configured source (verify-side twin of
/// new_chain — both MUST resolve the same file or verification is meaningless).
fn resolve_key(dir: &std::path::Path, key_file: Option<&str>) -> Result<crate::chain::ChainKey, String> {
    match key_file {
        Some(kf) => crate::chain::ChainKey::load_or_create_at(std::path::Path::new(kf)),
        None => crate::chain::ChainKey::load_or_create(dir),
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Minimal JWT claims decoder: `header.payload.signature` -> payload JSON.
/// base64url without padding, hand-rolled (no new dependency, plan §8).
/// Any malformed input returns None — the audit side path must never panic
/// or block the connection flow.
fn decode_jwt_claims(token: &str) -> Option<serde_json::Value> {
    let mut parts = token.split('.');
    let _hdr = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if payload.is_empty() { return None; }
    let bytes = base64url_decode(payload)?;
    let s = String::from_utf8(bytes).ok()?;
    serde_json::from_str(&s).ok()
}

fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let input: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in &input {
        buf = (buf << 6) | val(b)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Check free disk space percentage (0-100) on the given directory
#[cfg(unix)]
fn disk_free_percent(dir: &std::path::Path) -> Option<u64> {
    use std::ffi::CString;
    let c_path = CString::new(dir.to_str()?).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 { return None; }
    if stat.f_blocks == 0 { return None; }
    let free = stat.f_bavail as u64;
    let total = stat.f_blocks as u64;
    Some((free * 100) / total)
}

#[cfg(windows)]
fn disk_free_percent(dir: &std::path::Path) -> Option<u64> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = dir.to_str()?.encode_utf16().chain(std::iter::once(0)).collect();
    let mut free: u64 = 0;
    let mut total: u64 = 0;
    let mut _total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut _total_free)
    };
    if ok == 0 || total == 0 { return None; }
    Some((free * 100) / total)
}
