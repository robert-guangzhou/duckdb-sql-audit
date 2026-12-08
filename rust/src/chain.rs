use hmac::{Hmac, Mac};
use sha2::{Sha256, Digest};
use std::fs;
use std::path::Path;

pub struct ChainKey {
    key: Vec<u8>,
}

/// Fill buf with OS randomness without pulling in the getrandom crate.
#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom: {}", e))?;
    f.read_exact(buf).map_err(|e| format!("read urandom: {}", e))
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(algorithm: *const core::ffi::c_void,
                           buffer: *mut u8, length: u32,
                           flags: u32) -> u32; // NTSTATUS
    }
    // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;
    let rc = unsafe {
        BCryptGenRandom(core::ptr::null(), buf.as_mut_ptr(),
                        buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    if rc == 0 { // STATUS_SUCCESS
        Ok(())
    } else {
        Err(format!("BCryptGenRandom failed: NTSTATUS 0x{:08X}", rc))
    }
}

pub struct AuditChain {
    key: ChainKey,
    seq: u64,
    prev_hmac: String, // hex string of previous entry_hmac
}

type HmacSha256 = Hmac<Sha256>;

const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

impl ChainKey {
    /// Default location: <audit_dir>/chain.key (same disk as records).
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        Self::load_or_create_at(&dir.join("chain.key"))
    }

    /// Externalized key file (L1: key on a different mount/vault export than
    /// the audit records). Created with 0600 when missing (first-deploy
    /// convenience); rotating the key at runtime is NOT supported — old
    /// records would fail verification against the new key.
    pub fn load_or_create_at(key_path: &Path) -> Result<Self, String> {
        if key_path.exists() {
            let key = fs::read(key_path).map_err(|e| format!("read key file: {}", e))?;
            if key.len() < 32 {
                return Err("key file too short (min 32 bytes)".to_string());
            }
            Ok(Self { key })
        } else {
            // Generate random key via the OS RNG. Unix reads /dev/urandom;
            // Windows uses BCryptGenRandom (the /dev path does not exist
            // there — v2.0's urandom-only version broke key creation on
            // Windows, making every SET sql_audit_path to a fresh dir fail
            // and silently keep the previous directory).
            let mut key = vec![0u8; 32];
            fill_os_random(&mut key)?;
            // Write with 0600 permissions
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                if let Some(parent) = key_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::OpenOptions::new()
                    .write(true).create_new(true).mode(0o600)
                    .open(key_path)
                    .and_then(|mut f| f.write_all(&key))
                    .map_err(|e| format!("create key file: {}", e))?;
            }
            #[cfg(not(unix))]
            {
                fs::write(key_path, &key).map_err(|e| format!("create key file: {}", e))?;
            }
            Ok(Self { key })
        }
    }

    pub fn hmac_hex(&self, data: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.key).unwrap();
        mac.update(data);
        hex_encode(&mac.finalize().into_bytes())
    }

    pub fn key_bytes(&self) -> &[u8] {
        &self.key
    }

    pub fn is_same_key(&self, other_dir: &Path) -> bool {
        let other = other_dir.join("chain.key");
        if let Ok(data) = fs::read(&other) {
            return data == self.key;
        }
        false
    }
}

impl AuditChain {
    pub fn new(dir: &Path, resume_seq: u64, resume_prev: Option<String>) -> Result<Self, String> {
        let key = ChainKey::load_or_create(dir)?;
        Ok(Self {
            key,
            seq: resume_seq,
            prev_hmac: resume_prev.unwrap_or_else(|| ZERO_HASH.to_string()),
        })
    }

    /// Chain with an externalized key file (L1). Same resume semantics.
    pub fn new_with_key(key_path: &Path, resume_seq: u64,
                        resume_prev: Option<String>) -> Result<Self, String> {
        let key = ChainKey::load_or_create_at(key_path)?;
        Ok(Self {
            key,
            seq: resume_seq,
            prev_hmac: resume_prev.unwrap_or_else(|| ZERO_HASH.to_string()),
        })
    }

    pub fn key_bytes(&self) -> Vec<u8> {
        self.key.key_bytes().to_vec()
    }

    pub fn seq(&self) -> u64 { self.seq }

    pub fn chain_head(&self) -> &str { &self.prev_hmac }

    /// Undo the last build_entry. Used when the local sink rejects the
    /// record (halt policy): without rollback the in-memory chain advances
    /// over a record that never reaches disk, and every record written
    /// after a halt release would carry a dangling prev_hash.
    pub fn rollback(&mut self, prev_seq: u64, prev_hmac: String) {
        self.seq = prev_seq;
        self.prev_hmac = prev_hmac;
    }

    /// Adopt an external chain position (disk tail written by another
    /// process). Cross-process writers rebase before building so the chain
    /// stays linear instead of forking.
    pub fn rebase(&mut self, seq: u64, prev_hmac: String) {
        self.seq = seq;
        self.prev_hmac = prev_hmac;
    }

    /// Build the next record in the chain.
    /// canonical v2 (schema_ver 7, CRITICAL-fix C+E): text fields are
    /// byte-length-prefixed, so a field containing '|' can no longer shift
    /// a field boundary (the v1 plain concatenation was ambiguous — da
    /// d60fba5d). entry_hmac = HMAC(key, canonical).
    /// prev_hash MUST be inside the HMAC: otherwise an attacker can delete a
    /// record and rewire the successor's prev_hash field with all HMACs still
    /// verifying (splice attack, proven 2026-11-13).
    pub fn build_entry(&mut self, ts_ms: i64, record_type: &str,
                       principal: &str, verdict: &str,
                       query_sha256: &str) -> (u64, String) {
        self.seq += 1;
        self.seal_entry(self.seq, ts_ms, record_type, principal, verdict, query_sha256)
    }

    /// Seal a record at an EXTERNALLY allocated seq (unit tests / future
    /// external-seq scenarios; production paths use build_entry).
    pub fn seal_entry(&mut self, seq: u64, ts_ms: i64, record_type: &str,
                      principal: &str, verdict: &str,
                      query_sha256: &str) -> (u64, String) {
        debug_assert!(seq > self.seq, "seal_entry requires forward seq");
        let canonical = canonical_v2(
            seq, ts_ms, record_type, principal, verdict, query_sha256, &self.prev_hmac);
        let hmac = self.key.hmac_hex(canonical.as_bytes());
        self.seq = seq;
        self.prev_hmac = hmac.clone();
        (seq, hmac)
    }

    /// Verify a chain entry
    pub fn verify_entry(&self, seq: u64, ts_ms: i64, record_type: &str,
                        principal: &str, verdict: &str,
                        query_sha256: &str, prev_hash: &str,
                        entry_hmac: &str) -> bool {
        let canonical = canonical_v2(
            seq, ts_ms, record_type, principal, verdict, query_sha256, prev_hash);
        let expected = self.key.hmac_hex(canonical.as_bytes());
        ct_eq(&expected, entry_hmac)
    }
}

/// canonical v2: "seq|ts|{len}:{record_type}|{len}:{principal}|{len}:{verdict}
/// |{len}:{hash_field}|{len}:{prev_hash}". Numeric fields are bare digits;
/// every text field is byte-length-prefixed so '|' inside a value cannot
/// move a boundary.
fn canonical_v2(seq: u64, ts_ms: i64, record_type: &str, principal: &str,
                verdict: &str, hash_field: &str, prev_hash: &str) -> String {
    fn lp(out: &mut String, s: &str) {
        out.push_str(&s.len().to_string());
        out.push(':');
        out.push_str(s);
    }
    let mut c = String::with_capacity(96);
    c.push_str(&seq.to_string());
    c.push('|');
    c.push_str(&ts_ms.to_string());
    c.push('|');
    lp(&mut c, record_type);
    c.push('|');
    lp(&mut c, principal);
    c.push('|');
    lp(&mut c, verdict);
    c.push('|');
    lp(&mut c, hash_field);
    c.push('|');
    lp(&mut c, prev_hash);
    c
}

/// CONN composite hash field (CRITICAL-fix C, schema_ver 7): binds token_fp,
/// the full-sub hash, the STORED-prefix hash and the truncation flag into
/// the HMAC. Flipping sub_truncated or editing a truncated sub used to pass
/// verify because none of them were covered (da 2ea0b439).
pub fn conn_hash_field(token_fp: &str, sub_sha256: Option<&str>,
                       sub_prefix_sha256: Option<&str>, sub_truncated: bool) -> String {
    fn lp(s: Option<&str>) -> String {
        match s {
            Some(x) => format!("{}:{}", x.len(), x),
            None => "-".to_string(), // absent ≠ empty string
        }
    }
    format!("{}|{}|{}|{}",
            lp(Some(token_fp)), lp(sub_sha256), lp(sub_prefix_sha256),
            if sub_truncated { 1 } else { 0 })
}

/// Constant-time equality for the HMAC check (CRITICAL-fix D, da a87d9f54):
/// `==` returns at the first differing byte, which leaks a prefix-match
/// oracle when verification is repeatedly invoked on attacker-modified
/// records. Compare lengths first, then XOR-accumulate.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false; }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_entry_uses_external_seq_and_closes_chain() {
        let dir = std::env::temp_dir().join(format!("sa-chain-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = AuditChain::new(&dir, 0, None).unwrap();
        // global-seq simulation: S takes 1, C takes 2, S takes 3
        let (_, h1) = c.seal_entry(1, 1, "STMT", "p", "PASS", "qs1");
        let (_, h2) = c.seal_entry(2, 2, "CONN", "p", "ok", "tf1");
        let (_, h3) = c.seal_entry(3, 3, "STMT", "p", "PASS", "qs2");
        // chain head closes within the series regardless of seq gaps
        assert_eq!(c.seq(), 3);
        assert_eq!(c.chain_head(), h3.as_str());
        assert_ne!(h1, h2);
        // rollback restores seq+head; a skipped number stays skipped (legal gap)
        c.rollback(2, h2.clone());
        assert_eq!(c.seq(), 2);
        assert_eq!(c.chain_head(), h2.as_str());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_entry_matches_seal() {
        let dir = std::env::temp_dir().join(format!("sa-chain-vtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = AuditChain::new(&dir, 0, None).unwrap();
        let (seq, h) = c.seal_entry(7, 42, "CONN", "u", "ok", "fp");
        assert!(c.verify_entry(7, 42, "CONN", "u", "ok", "fp", ZERO_HASH, &h));
        assert!(!c.verify_entry(8, 42, "CONN", "u", "ok", "fp", ZERO_HASH, &h));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // TU-1 (CRITICAL-fix E): the v1 plain concatenation was ambiguous when a
    // text field contained '|' — different field tuples produced one
    // canonical string. Length prefixes must make that unconstructible.
    #[test]
    fn canonical_v2_disambiguates_pipe_in_fields() {
        let a = canonical_v2(1, 1, "STMT", "a|v", "P", "q1", ZERO_HASH);
        let b = canonical_v2(1, 1, "STMT", "a", "v|P", "q1", ZERO_HASH);
        assert_ne!(a, b);
        // round-trip determinism: same fields, same canonical
        assert_eq!(a, canonical_v2(1, 1, "STMT", "a|v", "P", "q1", ZERO_HASH));
        // '|' + ':' inside a value stay inert
        let c = canonical_v2(2, 2, "SYS", "x:1|y", "INFO", "d1", ZERO_HASH);
        assert!(c.contains("5:x:1|y"));
    }

    // TU-2 (CRITICAL-fix C): the CONN composite hash field separates the
    // full-sub hash, stored-prefix hash and truncation flag — every
    // single-field change must change the composite.
    #[test]
    fn conn_hash_field_composite_is_unambiguous() {
        let base = conn_hash_field("abcd1234", Some("ffff"), Some("ffff"), false);
        assert_eq!(base, conn_hash_field("abcd1234", Some("ffff"), Some("ffff"), false));
        assert_ne!(base, conn_hash_field("abcd1235", Some("ffff"), Some("ffff"), false));
        assert_ne!(base, conn_hash_field("abcd1234", Some("fffe"), Some("ffff"), false));
        assert_ne!(base, conn_hash_field("abcd1234", Some("ffff"), Some("fffe"), false));
        assert_ne!(base, conn_hash_field("abcd1234", Some("ffff"), Some("ffff"), true));
        assert_ne!(base, conn_hash_field("abcd1234", None, None, false));
    }

    // TU-3 (CRITICAL-fix D): constant-time compare is behaviorally correct.
    #[test]
    fn ct_eq_matches_and_differs() {
        assert!(ct_eq("deadbeef", "deadbeef"));
        assert!(!ct_eq("deadbeef", "deadbeeE"));
        assert!(!ct_eq("deadbeef", "deadbeef0"));
        assert!(ct_eq("", ""));
    }
}
