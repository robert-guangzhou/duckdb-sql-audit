# duckdb-sql-audit

Full-statement SQL auditing for DuckDB 2.0 — a loadable extension with a
Rust core: tamper-evident hash-chained local records + NATS publishing
(via the [nats_rw](https://github.com/robert-guangzhou/duckdb-nats-rw)
extension), with quack-server client attribution.

Records are split into two independently-retained series:

- **S-series** (STMT/SYS): every parsed statement plus hook/rechain system
  events → `audit-*.jsonl`, NATS subject `<subject>`,
  anchors on `<subject>.anchor`.
- **C-series** (CONN): connection open/reject events → `conn-*.jsonl`,
  NATS subject `<subject>.conn`, anchors on `<subject>.conn.anchor`.

Both series are sealed with the same chain key but keep **separate
prev_hash chains and separate seq counters** — each series counts its own
records 1..n (seq overlap across series is expected; cross-series
ordering is by timestamp / `conn_id`, never by seq). Verify enforces
per-series seq continuity (+1) plus prev_hash linkage. Statements are
correlated to their connection only by `conn_id`.

## What it does

- **Captures every statement** (DDL/DML/SELECT/SET/TX/EXPLAIN/PRAGMA) via
  the `parser_override` hook — pass-through, zero semantic change, no
  recursion (the bridge's own SQL runs under a thread-local guard).
- **Hash chains** (one per series): every record is a link —
  `entry_hmac = HMAC-SHA256(key, seq|ts|type|principal|verdict|hash_field|prev_hash)`.
  `sql_audit_verify()` walks each chain and reports the first bad seq;
  splicing (delete-a-record + rewire `prev_hash`) is detected because
  `prev_hash` is inside the HMAC. A seq gap within a series is itself a
  reported anomaly (lost/deleted record). Retention-pruned histories
  verify with retained-window semantics (`window_start_seq` exposes the
  head gap).
- **Connection records**: open/reject event, verdict, token fingerprint
  (sha256 of the client credential), authoritative rejection reason (via
  quack_oauth's audit log), self-reported `sub` (256-byte cap + full
  hash) and `azp`.
- **Local sinks**: append-only JSONL, size-based rotation, per-series
  retention (`prune`/`halt`), disk watermark guard, 0700/0600 permissions
  (POSIX), torn-tail recovery on reopen. Pruning one series never breaks
  the other's chain.
- **NATS publishing** via nats_rw (TLS/mTLS, connection pooling,
  async-nats): `local`/`nats`/`both`/`off` modes. Degraded mode: when
  NATS is unavailable, records automatically fall back to local files (no
  silent data loss) with 30s retry + automatic rebinding recovery.
  Records larger than the server's max_payload (default 1 MiB) are
  transparently segmented into `SQLASEG1` binary frames —
  `tools/sql_audit_sub.py` reassembles them.
- **Multi-process safe**: writers take a per-directory flock and rebase
  onto the disk tail (per series) — concurrent sessions on one audit dir
  keep both chains linear.
- **quack integration**: takes over `quack_authentication_function` /
  `quack_authorization_function` at LOAD (previous functions become
  delegates with faithful semantics). Auto-rechain: if the hooks are
  overwritten, the next health poll re-takes them, adopts the new
  function as delegate and writes a `rehook` SYS event into the chain.
- **Chain key**: by default inside the audit dir; can be externalized
  (`sql_audit_key_file`) to a different mount or vault export.

## Build

Requires: DuckDB extension build tree (`extension-ci-tools` + `duckdb/`
submodule — see the [extension template](https://github.com/duckdb/extension-template)),
Rust (cargo, stable).

```bash
cd rust && cargo build --release && cp target/release/libsql_audit.a ../src/
mkdir -p build && cd build
cmake .. -DGENERATE_EXTENSION=true -DCMAKE_BUILD_TYPE=Release
make -j
# → build/release/extension/sql_audit/sql_audit.duckdb_extension
```

## Usage

```sql
SET allow_unsigned_extensions=true;
LOAD '/path/to/sql_audit.duckdb_extension';
-- STRICT parser mode + quack hook takeover happen automatically at LOAD.

SELECT * FROM sql_audit_health();   -- counters per series, hook state, panics
SELECT * FROM sql_audit_verify();   -- per-chain check: s_ok/s_first_bad/
                                    -- s_total/s_head/s_window_start and
                                    -- the c_* twins for the CONN chain
SELECT sql_audit_rehook();          -- manual hook recovery
```

**Panic boundary.** Every Rust entry point is guarded: a panic inside the
extension is counted in `sql_audit_health().panics` (and logged to stderr)
instead of terminating DuckDB. Log writes never panic when stderr cannot be
written, and a panic that happens while an internal lock is held is recovered
from — the engine keeps recording; `panics` is the signal that it happened.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `sql_audit_path` | `~/.duckdb/sql_audit` | audit directory (both series' files + chain key) |
| `sql_audit_key_file` | *(empty)* | externalized chain key (different mount/vault) |
| `sql_audit_max_file_mb` | 64 | rotation size (both series) |
| `sql_audit_retention_files` | 32 | max `audit-*` files (S-series) |
| `sql_audit_retention_policy` | `prune` | S-series: `prune` or `halt` |
| `sql_audit_conn_retention_files` | 32 | max `conn-*` files (C-series, independent) |
| `sql_audit_conn_retention_policy` | `prune` | C-series: `prune` or `halt` (independent) |
| `sql_audit_disk_free_pct` | 5 | stop writing below this free % (0 = disabled) |
| `sql_audit_mode` | `local` | `local` / `nats` / `both` / `off` |
| `sql_audit_nats_subject` | `sqlaudit` | S-series subject; CONN on `<subject>.conn`, anchors on `.anchor` / `.conn.anchor` |
| `sql_audit_nats_secret_name` | *(empty)* | name of a `nats_rw` SECRET with credentials |
| `sql_audit_nats_rw_path` | *(empty)* | explicit path to the nats_rw binary the bridge LOADs on its own connection (empty = bare `LOAD nats_rw` via the extension directory) |
| `sql_audit_nats_confirm` | false | PING/PONG ack per publish |
| `sql_audit_auto_hook` | true | auto re-take quack hooks when overwritten |

### NATS publishing

```sql
-- 1. Install and load nats_rw
INSTALL nats_rw FROM community;
LOAD nats_rw;

-- 2. Create an nats_rw secret (URL + credentials)
CREATE SECRET my_nats (
    TYPE nats_rw,
    URL 'nats://localhost:4222',
    TOKEN 'my-token'              -- or: USER 'alice', PASSWORD 's3cret'
                                 -- or: NKEY / CREDS / TLS fields
);

-- 3. Configure sql_audit
LOAD sql_audit;
SET sql_audit_nats_secret_name = 'my_nats';
SET sql_audit_mode = 'both';

-- 4. Execute statements — records publish to <subject> (STMT/SYS)
--    and <subject>.conn (CONN) via nats_rw
SELECT 1;
```

### Record schema (v7)

Common chain header on every record: `seq, schema_ver(=7), ts_ms,
record_type(STMT|CONN|SYS), prev_hash, entry_hmac, principal, verdict`.
Payloads: STMT → `query_sha256/query_len/query` (+`conn_id` when
attributed); CONN → `conn_id, event, verdict, token_fp, reason, sub,
sub_truncated, sub_sha256, sub_prefix_sha256, azp`; SYS → `event_type,
detail, detail_sha256`.

Chain format v2 (schema_ver 7): the HMAC canonical length-prefixes every
text field (no concatenation ambiguity), the comparison at verify time is
constant-time, and CONN records HMAC a composite hash field
(`token_fp | sub_sha256 | sub_prefix_sha256 | truncation flag`) — editing a
truncated `sub`, flipping `sub_truncated`, or deleting `sub` breaks the
chain. Records written by ≤ v2.1.x (schema_ver ≤ 6) do not verify under
this format.

## tools/sql_audit_sub.py

Subscriber-side companion: subscribes to both series' record and anchor
subjects, reassembles `SQLASEG1` segments (5s incompleteness reporting,
per-series reassembly), optionally re-verifies every record HMAC
(`--keyfile`) against either chain, and `--reconcile <audit_dir>` reports
per-series tail loss (records on disk above the highest received seq).

## Tests

- `tests/comprehensive_final.py` — 83 cases: capture/regression, chain
  attacks (field tamper / key swap / splice, per series), rotation &
  retention (per series + independence), halt rollback & isolation,
  NATS modes & outage cooldown, attribution, ACL/gatekeeper/quack
  co-existence, auto-rechain, multi-process, crash/oversize, subscriber
  e2e, C-series split (routing, dual topic, independent retention, halt
  isolation, dual anchors, oversize CONN segmentation), parallel-series
  linearity, and the critical-fix regression group G15 (delegate-name
  injection fails closed on both hooks; the dispatch exemption is
  exact-match only — prefix + trailing payload is audited; truncated-sub
  tamper / flag flip / sub deletion all detected).
- `tests/manual_verify_v201.py` — 11 standalone end-to-end cases for
  independent verification (incl. MV-10 C-series split).
- `tests/p4_integration.py` — 26 cases + 7 documented skips against a
  real Keycloak realm (requires the realm container).
- `tests/ffi_panic_e2e.py` — 11 end-to-end scenarios for the panic boundary
  (no NATS/ACL needed): disk-guard warning and `SET sql_audit_path` with the
  stderr reader closed (the process used to abort with `0xC0000409`),
  capture-path panic counting, a held-lock panic in the consumer thread
  followed by recovery, and path edge values. Needs a built extension and the
  DuckDB CLI: `python -I tests/ffi_panic_e2e.py --ext <sql_audit.duckdb_extension> --shell <duckdb> --out <new dir>`.
- `test/sql/sql_audit.test` — offline sqllogictest smoke (12 assertions, no
  env needed).
- `test/sql/sql_audit_panic_isolation.test` — env-gated
  (`require-env SQL_AUDIT_INJECT_PANIC_LOCKED=1`, skipped otherwise): a
  one-shot hook makes the consumer thread panic while holding the chain and
  sink locks; the file asserts the panic is counted once and the engine keeps
  recording. Run it in its own unittest process.

Test hooks (env-gated, fire at most once per process, tests only):
`SQL_AUDIT_INJECT_PANIC` panics on the capture path;
`SQL_AUDIT_INJECT_PANIC_LOCKED` panics in the consumer thread under the
chain + sink locks.

## Known boundaries (documented, by design)

- A root attacker who can read the chain key can recompute either chain —
  mitigate by externalizing the key (`sql_audit_key_file`) and relying on
  NATS anchors as cross-end evidence.
- A power-loss-torn **last** record is not locally detectable; cross-end
  detection via `--reconcile`.
- NATS PUB is fire-and-forget unless `sql_audit_nats_confirm=true`.
- Truncated `sub` values cannot be hash-reverified against the ORIGINAL text
  (it is not stored); since v2.2 the stored prefix is itself hash-bound into
  the HMAC composite, so editing the stored prefix, flipping the truncation
  flag or deleting `sub` breaks the chain. The prefix is byte-budgeted to
  ≤256B.
- C08–C12 (server_uri / client ip / host / version / platform) require
  upstream quack callback changes; recorded as null today.
- **Windows**: 0700/0600 permission bits are not enforced (use NTFS ACLs
  outside DuckDB if required). Key generation uses BCryptGenRandom.
- **One audit engine per process**: chain/path/mode state is
  process-global; the NATS bridge binds to the database of the last
  `SET sql_audit_nats_secret_name` and self-heals (rebounds) when a newer
  database is loaded after the owning session closed. One database per
  process is the recommended deployment.
