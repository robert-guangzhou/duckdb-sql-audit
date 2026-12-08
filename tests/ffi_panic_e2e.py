#!/usr/bin/env python3
"""FFI panic-boundary end-to-end regression for duckdb-sql-audit.

Plan: plans/sql-audit-ffi-panic-boundary-fix-test-plan.md §三 (TE-01..TE-11)

Runs the sql_audit extension inside the prebuilt DuckDB CLI shell, one child
process per scenario, and checks every scenario against expectations that are
declared up front and never adjusted to make a scenario pass.

Two kinds of checks per scenario:
  proc -- process level: exit code, marker statements, health polls answered
  obs  -- observability: the `panics` health column and the log lines

Usage:
    python -I ffi_panic_e2e.py --ext EXT --shell SHELL --out OUTDIR [--only TE-02,TE-03]

`--out` must not exist or must be empty: history is never reused or deleted
(exit 2 otherwise).
"""
import argparse
import hashlib
import os
import subprocess
import sys
import threading
import time

BIG = 300000          # bytes of literal text per big statement
N_BIG = 5
POLL_DELAY = "SELECT count(*) FROM range(20000000) AS n;"
N_POLLS = 40
N_POLLS_HOOK = 10
HEALTH = "SELECT * FROM sql_audit_health();"
TIMEOUT_S = 60
INJECT_VARS = ("SQL_AUDIT_INJECT_PANIC", "SQL_AUDIT_INJECT_PANIC_LOCKED")
OWN_FILES = ("stdout.txt", "stderr.txt", "input.sql")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def prelude(ext):
    return ["SET allow_extensions_metadata_mismatch=true;", "LOAD '%s';" % ext]


def load_setup(ext, guard_pct):
    return prelude(ext) + ["SET sql_audit_max_file_mb=1;",
                           "SET sql_audit_disk_free_pct=%d;" % guard_pct]


def scenarios(ext, out):
    big = ["SELECT length('%s') AS n;" % ("x" * BIG) for _ in range(N_BIG)]
    polls = [POLL_DELAY, HEALTH] * N_POLLS
    hook_polls = [POLL_DELAY, HEALTH] * N_POLLS_HOOK
    after_set = ["SELECT 'after-set' AS s;", HEALTH]
    trip = load_setup(ext, 100) + big
    halt = prelude(ext) + ["SET sql_audit_max_file_mb=1;", "SET sql_audit_disk_free_pct=0;",
                           "SET sql_audit_retention_files=1;", "SET sql_audit_retention_policy='halt';"] + big + polls
    hook_stmts = prelude(ext) + ["SELECT 1 AS n;"] + hook_polls + ["SELECT 'end' AS s;"]
    hook_env = {"SQL_AUDIT_INJECT_PANIC_LOCKED": "1"}

    def d(name):
        return os.path.join(out, name).replace("\\", "/")

    def col(R, key):
        """Integer values of one health column over all answered rows (None if the
        column is missing or no poll was answered)."""
        if not R["rows"]:
            return None
        try:
            return [int(r[key]) for r in R["rows"]]
        except (KeyError, ValueError):
            return None

    def exit0(R):
        return R["rc"] == 0 and not R["timed_out"]

    def answered(n):
        return lambda R: len(R["rows"]) == n

    def header17(R):
        # c_halted stays column 16, panics is appended as column 17
        return len(R["headers"]) == 17 and R["headers"][-2:] == ["c_halted", "panics"]

    def no_panics(R):
        p = col(R, "panics")
        return bool(p) and max(p) == 0

    def halted_true(R):
        return any(r.get("halted") == "true" for r in R["rows"])

    def stdout_has(s):
        return lambda R: s in R["stdout"]

    def stderr_has(s):
        return lambda R: s in R["stderr"]

    def stderr_lacks(s):
        return lambda R: s not in R["stderr"]

    def stderr_line_with(*parts):
        return lambda R: any(all(p in ln for p in parts) for ln in R["stderr"].splitlines())

    def last_eq(key, val):
        return lambda R: bool(R["rows"]) and R["rows"][-1].get(key) == val

    def first_eq(key, val):
        return lambda R: bool(R["rows"]) and R["rows"][0].get(key) == val

    def hook_panics(R):
        # counted once, and the consumer thread did not keep panicking
        p = col(R, "panics")
        return bool(p) and max(p) == 1 and p[-1] == 1

    def last_records_ge1(R):
        try:
            return int(R["rows"][-1]["records"]) >= 1
        except (IndexError, KeyError, ValueError):
            return False

    def stderr_bytes_have(*parts):
        return lambda R: all(p in R["stderr_bytes"] for p in parts)

    # name, stderr mode, extra env, statements, proc checks, obs checks
    return [
        ("TE-01", "intact", {}, trip + polls,
         [("exit == 0", exit0)],
         [("stderr has 'disk guard'", stderr_has("disk guard")),
          ("halted true in some poll", halted_true),
          ("header 17 columns", header17),
          ("panics == 0 in every poll", no_panics),
          ("stderr lacks 'panicked'", stderr_lacks("panicked"))]),
        ("TE-02", "broken", {}, trip + polls,
         [("exit == 0", exit0), ("40 polls answered", answered(N_POLLS))],
         [("header 17 columns", header17), ("panics == 0 in every poll", no_panics)]),
        ("TE-03", "broken", {}, prelude(ext) + ["SET sql_audit_path='%s';" % (d("TE-03") + "/alt-audit")] + after_set,
         [("exit == 0", exit0), ("stdout has 'after-set'", stdout_has("after-set"))],
         [("header 17 columns", header17), ("panics == 0", no_panics)]),
        ("TE-04", "broken", {}, halt,
         [("exit == 0", exit0)],
         [("halted true in some poll", halted_true),
          ("header 17 columns", header17),
          ("panics == 0 in every poll", no_panics)]),
        ("TE-05", "intact", {"SQL_AUDIT_INJECT_PANIC": "1"},
         prelude(ext) + ["SELECT 1 AS n;", "SELECT 2 AS n;", HEALTH],
         [("exit == 0", exit0)],
         [("header 17 columns", header17),
          ("last row captured == 0", last_eq("captured", "0")),
          ("last row panics == 3", last_eq("panics", "3")),
          ("stderr has 'injected: capture path'", stderr_has("injected: capture path")),
          ("stderr has 'panic caught at sql_audit_capture'", stderr_has("panic caught at sql_audit_capture"))]),
        ("TE-06", "intact", hook_env, hook_stmts,
         [("exit == 0", exit0), ("stdout has 'end'", stdout_has("end")),
          ("10 polls answered", answered(N_POLLS_HOOK))],
         [("header 17 columns", header17),
          ("panics max == 1 and last == 1", hook_panics),
          ("first row halted == false", first_eq("halted", "false")),
          ("last row records >= 1", last_records_ge1),
          ("stderr line has 'panic caught at' + 'consumer thread'",
           stderr_line_with("panic caught at", "consumer thread")),
          ("stderr lacks 'SET sql_audit_path failed'", stderr_lacks("SET sql_audit_path failed"))]),
        ("TE-07", "broken", hook_env, hook_stmts,
         [("exit == 0", exit0), ("stdout has 'end'", stdout_has("end")),
          ("10 polls answered", answered(N_POLLS_HOOK))],
         [("header 17 columns", header17), ("panics max == 1 and last == 1", hook_panics)]),
        ("TE-08", "intact", {}, prelude(ext) + ["SET sql_audit_path='%s';" % (d("TE-08") + "/\u5ba1\u8ba1\u76ee\u5f55")] + after_set,
         [("exit == 0", exit0), ("stdout has 'after-set'", stdout_has("after-set"))],
         [("header 17 columns", header17),
          ("stderr bytes have 'path switched to' + the non-ASCII name",
           stderr_bytes_have(b"path switched to", "\u5ba1\u8ba1\u76ee\u5f55".encode("utf-8"))),
          ("panics == 0", no_panics),
          ("stderr lacks 'panicked'", stderr_lacks("panicked"))]),
        ("TE-09", "intact", {}, prelude(ext) + ["SET sql_audit_path='';"] + after_set,
         [("exit == 0", exit0), ("stdout has 'after-set'", stdout_has("after-set"))],
         [("header 17 columns", header17), ("panics == 0", no_panics),
          ("stderr lacks 'panicked'", stderr_lacks("panicked"))]),
        ("TE-10", "intact", {}, prelude(ext) + ["SET sql_audit_path='pdir/bin' || chr(0) || 'ignored';"] + after_set,
         [("exit == 0", exit0), ("stdout has 'after-set'", stdout_has("after-set"))],
         [("header 17 columns", header17),
          ("stderr has 'SET sql_audit_path failed rc=-1'", stderr_has("SET sql_audit_path failed rc=-1")),
          ("stderr lacks 'path switched to' (no switch happened)", stderr_lacks("path switched to")),
          ("panics == 0", no_panics),
          ("stderr lacks 'panicked'", stderr_lacks("panicked"))]),
        ("TE-11", "intact", {}, prelude(ext) + ["SET sql_audit_path=NULL;"] + after_set,
         [("exit == 0", exit0), ("stdout has 'after-set'", stdout_has("after-set"))],
         [("header 17 columns", header17), ("panics == 0", no_panics),
          ("stderr lacks 'panicked'", stderr_lacks("panicked"))]),
    ]


def audit_files(root):
    """Every file under the scenario directory except the scratch home and this
    driver's own three output files."""
    rows = []
    for dp, _dn, fns in os.walk(root):
        rel = os.path.relpath(dp, root).replace("\\", "/")
        if rel == "home" or rel.startswith("home/"):
            continue
        for fn in sorted(fns):
            if rel == "." and fn in OWN_FILES:
                continue
            try:
                size = os.path.getsize(os.path.join(dp, fn))
            except OSError:
                size = -1
            rows.append("%s size=%d" % (fn if rel == "." else rel + "/" + fn, size))
    return rows


def run_one(shell, mode, env_extra, stmts, base, name):
    d = os.path.join(base, name)
    home = os.path.join(d, "home")
    os.makedirs(home)
    env = os.environ.copy()
    for v in INJECT_VARS:
        env.pop(v, None)
    env["HOME"] = home.replace("\\", "/")
    env["USERPROFILE"] = home
    env.update(env_extra)
    sql = "\n".join(stmts) + "\n"
    t0 = time.time()
    p = subprocess.Popen([shell, "-unsigned", "-batch", "-list", ":memory:"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, cwd=d, env=env)
    err_buf = bytearray()
    if mode == "broken":
        # The log reader has gone away: close the parent's read end right after
        # the child is spawned, before it writes anything.
        p.stderr.close()
        err_th = None
    else:
        def drain_err():
            while True:
                chunk = p.stderr.read(4096)
                if not chunk:
                    break
                err_buf.extend(chunk)
        err_th = threading.Thread(target=drain_err)
        err_th.start()
    out_buf = bytearray()

    def drain_out():
        while True:
            chunk = p.stdout.read(4096)
            if not chunk:
                break
            out_buf.extend(chunk)

    out_th = threading.Thread(target=drain_out)
    out_th.start()
    stdin_err = ""
    try:
        p.stdin.write(sql.encode("utf-8"))
        p.stdin.close()
    except OSError as e:
        stdin_err = "%s: %s" % (type(e).__name__, e)
    timed_out = False
    try:
        rc = p.wait(timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        rc = p.wait()
    out_th.join()
    if err_th:
        err_th.join()
    dur = time.time() - t0
    files = audit_files(d)
    with open(os.path.join(d, "stdout.txt"), "wb") as f:
        f.write(out_buf)
    with open(os.path.join(d, "stderr.txt"), "wb") as f:
        f.write(err_buf)
    with open(os.path.join(d, "input.sql"), "w", encoding="utf-8", newline="\n") as f:
        f.write(sql)
    stdout = out_buf.decode("utf-8", "replace")
    return {
        "rc": rc, "timed_out": timed_out, "dur": dur, "stdin_err": stdin_err,
        "stdout": stdout, "stderr": err_buf.decode("utf-8", "replace"),
        "stderr_bytes": bytes(err_buf), "files": files,
        "headers": parse_health(stdout)[0], "rows": parse_health(stdout)[1],
    }


def parse_health(stdout):
    """Column names and row dicts of every sql_audit_health() result, in order.
    In -list mode each result is two lines: the header (column names come from
    the result set itself) and the row."""
    lines = stdout.splitlines()
    headers, rows = [], []
    for i, ln in enumerate(lines):
        if ln.startswith("captured|") and i + 1 < len(lines):
            if not headers:
                headers = ln.split("|")
            rows.append(dict(zip(ln.split("|"), lines[i + 1].split("|"))))
    return headers, rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ext", required=True)
    ap.add_argument("--shell", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="", help="comma-separated scenario names")
    a = ap.parse_args()
    # Every child runs with its own cwd: address both binaries absolutely, with
    # forward slashes (safe inside the LOAD literal).
    a.ext = os.path.abspath(a.ext).replace("\\", "/")
    a.shell = os.path.abspath(a.shell).replace("\\", "/")
    out = a.out
    if os.path.exists(out) and os.listdir(out):
        print("REFUSING: --out exists and is not empty (history is never reused or deleted): %s" % out)
        return 2
    os.makedirs(out, exist_ok=True)
    log_lines = []

    def log(s=""):
        log_lines.append(s)
        print(s)

    log("# run start %s pid=%d" % (time.strftime("%Y-%m-%d %H:%M:%S"), os.getpid()))
    log("# %s sha256=%s" % (os.path.basename(__file__), sha256(os.path.abspath(__file__))))
    log("# ext=%s sha256=%s mtime=%s" % (a.ext, sha256(a.ext),
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(a.ext)))))
    log("# shell=%s sha256=%s mtime=%s" % (a.shell, sha256(a.shell),
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(a.shell)))))
    only = set(x for x in a.only.split(",") if x)

    results = []
    for name, mode, env_extra, stmts, proc, obs in scenarios(a.ext, out):
        if only and name not in only:
            continue
        r = run_one(a.shell, mode, env_extra, stmts, out, name)
        proc_res = [(label, fn(r)) for label, fn in proc]
        obs_res = [(label, fn(r)) for label, fn in obs]
        r["proc_ok"] = all(ok for _l, ok in proc_res)
        r["obs_ok"] = all(ok for _l, ok in obs_res)
        results.append((name, r))
        log("")
        log("=== %s ===" % name)
        log("stderr=%s env_extra=%s statements=%d sql_sha256=%s" % (
            mode, sorted(env_extra.items()), len(stmts),
            hashlib.sha256(("\n".join(stmts) + "\n").encode("utf-8")).hexdigest()))
        log("exit=%d (0x%08X) duration=%.2fs timed_out=%s stdin_err=%s" % (
            r["rc"], r["rc"] & 0xFFFFFFFF, r["dur"], r["timed_out"], r["stdin_err"] or "none"))
        log("health columns=%d last two=%s polls answered=%d" % (
            len(r["headers"]), r["headers"][-2:], len(r["rows"])))
        if r["rows"]:
            log("first health row: %s" % r["rows"][0])
            log("last health row: %s" % r["rows"][-1])
        for key in ("disk guard", "path switched", "panic caught at", "injected", "panicked",
                    "SET sql_audit_path failed"):
            hit = [ln for ln in r["stderr"].splitlines() if key in ln]
            if hit:
                log("stderr[%s] x%d first=%r" % (key, len(hit), hit[0][:220]))
        log("last stdout line: %r" % ((r["stdout"].splitlines() or [""])[-1][:120],))
        for row in r["files"]:
            log("file: %s" % row)
        for kind, res in (("proc", proc_res), ("obs", obs_res)):
            for label, ok in res:
                log("  %s %-58s %s" % (kind, label, "ok" if ok else "FAIL"))
        log("%s %s" % (name, "PASS" if (r["proc_ok"] and r["obs_ok"]) else "FAIL"))

    codes = {n: r["rc"] for n, r in results}
    n_total = len(results)
    n_pass = sum(1 for _n, r in results if r["proc_ok"] and r["obs_ok"])
    n_proc = sum(1 for _n, r in results if r["proc_ok"])
    n_obs = sum(1 for _n, r in results if r["obs_ok"])
    log("")
    log("exit codes: %s" % codes)
    log("# run end %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    log("SUMMARY PASS: %d FAIL: %d TOTAL: %d" % (n_pass, n_total - n_pass, n_total))
    log("SUMMARY PROC PASS: %d/%d" % (n_proc, n_total))
    log("SUMMARY OBS PASS: %d/%d" % (n_obs, n_total))
    with open(os.path.join(out, "run.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(log_lines) + "\n")
    return 0 if n_pass == n_total else 1


if __name__ == "__main__":
    sys.exit(main())
