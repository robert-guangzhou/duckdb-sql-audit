//! FFI boundary guard: the one place where panics from the Rust core are
//! stopped before they can unwind into DuckDB (a panic escaping an
//! `extern "C"` function aborts the host process).
//!
//! Also holds the two non-panicking primitives the core uses on its own code
//! paths: `warnln!` (a stderr write that never panics) and `lock_ok` (a
//! `Mutex` guard that survives poisoning).

use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Panics caught at the FFI boundary or in the consumer thread since load.
pub static PANICS: AtomicI64 = AtomicI64::new(0);
const LOG_FIRST: i64 = 10;
const LOG_EVERY: i64 = 1000;

/// Run `f` as the body of an `extern "C"` entry. A panic inside `f` is
/// counted, logged and turned into `default` instead of unwinding across the
/// C boundary. `site` is the entry's name.
pub fn guarded<T>(default: T, site: &'static str, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => {
            record_panic(site);
            default
        }
    }
}

/// Count a caught panic and log it (site + running total; never the payload,
/// which may carry SQL text). Rate-limited so a per-record panic cannot flood
/// stderr; the counter itself is exact.
pub fn record_panic(site: &str) {
    let n = PANICS.fetch_add(1, Ordering::SeqCst) + 1;
    if n <= LOG_FIRST || n % LOG_EVERY == 0 {
        warnln(format_args!("sql_audit: panic caught at {} (total={})", site, n));
    }
}

/// `eprintln!` panics when stderr cannot be written; this one returns.
pub fn warnln(args: fmt::Arguments) {
    let _ = std::io::stderr().write_fmt(format_args!("{}\n", args));
}

#[macro_export]
macro_rules! warnln {
    ($($arg:tt)*) => { $crate::ffi_guard::warnln(format_args!($($arg)*)) };
}

/// `Mutex::lock()` that recovers from poisoning instead of panicking: the
/// engine's locks guard plain state (`Option<T>`, counters), so the data left
/// behind by a panic that held one is still usable.
pub fn lock_ok<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// 对应 plan: plans/sql-audit-ffi-panic-boundary-fix-test-plan.md §三 | 用例: TU-01, TU-02, TU-03a, TU-03b, TU-04
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    // TU-01 and TU-02 both observe the global counter: serialize them so the
    // "unchanged" assertion cannot race with the "+1" one.
    static PANICS_SER: Mutex<()> = Mutex::new(());

    #[test]
    fn tu01_guarded_passes_value_through() {
        let _ser = lock_ok(&PANICS_SER);
        let before = PANICS.load(Ordering::SeqCst);
        let got: i32 = guarded(0, "tu01", || 7);
        assert_eq!(got, 7);
        assert_eq!(PANICS.load(Ordering::SeqCst), before);
    }

    #[test]
    fn tu02_guarded_returns_default_and_counts() {
        let _ser = lock_ok(&PANICS_SER);
        let before = PANICS.load(Ordering::SeqCst);
        let got: i32 = guarded(-1, "tu02", || -> i32 { panic!("tu02") });
        assert_eq!(got, -1);
        assert_eq!(PANICS.load(Ordering::SeqCst), before + 1);
    }

    /// Child half of the broken-stderr probe (TU-03a / TU-03b). A no-op in a
    /// normal `cargo test` run; the parent picks the behavior via env.
    #[test]
    fn child_entry() {
        let Ok(kind) = std::env::var("SQL_AUDIT_TEST_CHILD") else { return };
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        match kind.as_str() {
            "warnln" => { crate::warnln!("child warnln probe"); }
            // control group: the panicking print, test code only
            "eprintln" => { eprintln!("child eprintln probe"); }
            _ => {}
        }
        let _ = std::io::stdout().write_all(b"CHILD_OK\n");
    }

    /// Re-run this test binary with `child_entry` only. The parent's read end
    /// of the child's stderr pipe is closed before the child is told to print,
    /// i.e. the write fails the same way it does when the log reader is gone.
    /// `--nocapture` is required: with the default capture, `eprintln!` in the
    /// control group would go to an in-memory buffer instead of stderr.
    fn run_child(kind: &str) -> std::process::Output {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "ffi_guard::tests::child_entry", "--nocapture"])
            .env("SQL_AUDIT_TEST_CHILD", kind)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        drop(child.stderr.take().unwrap());
        child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        child.wait_with_output().unwrap()
    }

    #[test]
    fn tu03a_warnln_survives_closed_stderr_reader() {
        let out = run_child("warnln");
        assert!(out.status.success(), "child exit status {:?}", out.status);
        assert!(String::from_utf8_lossy(&out.stdout).contains("CHILD_OK"));
    }

    #[test]
    fn tu03b_control_eprintln_aborts() {
        let out = run_child("eprintln");
        assert!(!out.status.success(), "child exit status {:?}", out.status);
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CHILD_OK"));
    }

    #[test]
    fn tu04_lock_ok_normal_and_poisoned() {
        let m = Mutex::new(5);
        assert_eq!(*lock_ok(&m), 5);
        assert!(!m.is_poisoned());
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = m.lock().unwrap();
            panic!("tu04");
        }));
        assert!(m.is_poisoned());
        assert_eq!(*lock_ok(&m), 5);
        *lock_ok(&m) = 6;
        assert_eq!(*lock_ok(&m), 6);
        m.clear_poison();
        assert!(!m.is_poisoned());
    }
}
