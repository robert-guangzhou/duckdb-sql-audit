// sql_audit_bridge.cpp — C++ bridge connecting sql_audit's Rust engine to
// the nats_rw extension via DuckDB's SQL layer.
//
// Architecture: Rust consumer thread → FFI → Connection.Query(SQL) →
// nats_rw_publish_batch() → NATS. This replaces the hand-written raw TCP
// client (sink_nats.rs) with nats_rw's async-nats/TLS/pooled connection.

#include "duckdb.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/config.hpp"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace duckdb {

// ============================================================
// 1. DatabaseInstance capture + persistent bridge connection
//
//    The bridge keeps ONE long-lived Connection: its ClientContext
//    holds a shared_ptr<DatabaseInstance>, so the database outlives
//    user-side close() while queued audit records still publish
//    (fixes the teardown race where the Rust consumer thread ran
//    bridge SQL against an already-destroyed instance). Reused per
//    publish, it also amortizes connection setup and the one-time
//    nats_rw LOAD.
//
//    Binding: SetBridgeDatabase only records the newest instance (plain
//    store — taking the connection mutex here could deadlock against a
//    LoadInternal that holds the catalog lock while the consumer thread
//    holds that mutex waiting on the same catalog lock). The connection
//    lazily binds to g_bridge_db at first use on the consumer thread and
//    re-binds only when a publish fails with a missing-function error
//    after a newer database was loaded (single-threaded rebinding, no
//    cross-thread lock ordering).
// ============================================================

static DatabaseInstance *g_bridge_db = nullptr;
static Connection *g_bridge_con = nullptr;
static DatabaseInstance *g_bridge_con_db = nullptr;
static std::mutex g_bridge_con_mu;
static std::string g_nats_rw_load_sql = "LOAD nats_rw";
// Set when a new secret was configured on another database: the consumer
// thread retires the connection at the next publish (no cross-thread
// deletion, no lock-ordering with DuckDB internals).
static std::atomic<bool> g_bridge_rebind_pending{false};

void SetBridgeDatabase(DatabaseInstance *db) {
    g_bridge_db = db;
}

void RequestBridgeRebind() {
    g_bridge_rebind_pending.store(true);
}

extern "C" void sql_audit_bridge_set_nats_rw_path(const char *path, int64_t len) {
    if (!path || len <= 0) {
        g_nats_rw_load_sql = "LOAD nats_rw";
        return;
    }
    std::string p(path, (size_t)len);
    // quote-escape the path for a LOAD '<path>' literal
    std::string esc;
    for (char c : p) {
        if (c == '\'') esc += "''";
        else esc += c;
    }
    g_nats_rw_load_sql = "LOAD '" + esc + "'";
}

// Consumer-thread only. Caller holds g_bridge_con_mu.
static Connection &BridgeConnection() {
    if (!g_bridge_con) {
        g_bridge_con = new Connection(*g_bridge_db);
        g_bridge_con_db = g_bridge_db;
    }
    return *g_bridge_con;
}

// Re-bind to the newest database (e.g. the original binding's catalog
// never got nats_rw because an earlier connection was created first).
// Consumer-thread only. Caller holds g_bridge_con_mu.
static void RebindBridgeConnection() {
    if (g_bridge_con) {
        delete g_bridge_con;
        g_bridge_con = nullptr;
    }
}

// ============================================================
// 2. BridgeGuard RAII (prevents auditing the bridge's own SQL)
// ============================================================

static thread_local bool g_in_bridge = false;

struct BridgeGuard {
    BridgeGuard()  { g_in_bridge = true; }
    ~BridgeGuard() { g_in_bridge = false; }  // exception-safe reset
};

bool IsInBridge() {
    return g_in_bridge;
}

// ============================================================
// 3. SQL escaping (DuckDB literals: only ' needs '' doubling).
//    Payloads travel as hex and are rebuilt with unhex().
// ============================================================

static string bridge_escape(const char *s) {
    string out;
    for (const char *p = s; *p; p++) {
        if (*p == '\'') {
            out += "''";
        } else {
            out += *p;
        }
    }
    return out;
}

// ============================================================
// 4. Bridge publish FFI (called from Rust consumer thread)
//
//    One subject per call; payloads arrive hex-encoded with explicit
//    lengths (binary SEG frames contain NULs — C strings are unusable)
//    and are rebuilt as unhex('<hex>'): hex chars need no SQL escaping,
//    so text and binary take one unambiguous byte-exact path.
// ============================================================

#define BRIDGE_BATCH_SIZE 64
#define BRIDGE_DEFAULT_TIMEOUT_SEC 30
#define BRIDGE_MAX_SQL_BYTES (24 * 1024 * 1024)

extern "C" int32_t sql_audit_bridge_publish(
    const char *subject,
    const uint8_t **payloads,
    const int64_t *payload_lens,
    int64_t count,
    const char *secret_name,
    int32_t confirm,
    uint32_t timeout_sec,
    char *err_buf,
    int64_t err_len
) {
    if (!g_bridge_db) {
        snprintf(err_buf, err_len, "bridge: DatabaseInstance not captured");
        return -1;
    }
    if (count <= 0) return 0;
    if (timeout_sec == 0) timeout_sec = BRIDGE_DEFAULT_TIMEOUT_SEC;

    // Whole-body guard: ANY exception (including Connection construction /
    // a database mid-teardown) is converted to an error return — a foreign
    // exception crossing this C boundary into Rust aborts the process.
    int32_t total_published = 0;
    try {

    BridgeGuard guard;
    string subj = bridge_escape(subject ? subject : "");
    string secret = bridge_escape(secret_name ? secret_name : "");
    string confirm_lit = confirm ? "true" : "false";

    // Attempt 2 happens only when a publish failed because the bound
    // connection's catalog lacks nats_rw_publish_batch AND a newer database
    // was loaded since the binding (typical in-process sequence: first db
    // without nats_rw, later db with it). Rebinding happens here on the
    // consumer thread only — no cross-thread lock ordering with LoadInternal.
    for (int attempt = 0; attempt < 2; attempt++) {
    std::lock_guard<std::mutex> lock(g_bridge_con_mu);
    if (g_bridge_rebind_pending.exchange(false)
        && g_bridge_con && g_bridge_db != g_bridge_con_db) {
        RebindBridgeConnection(); // consumer-thread retirement, lock held
    }
    Connection &con = BridgeConnection();

    // duckdb 2.0 scopes LOAD per connection: the nats_rw the user loaded on
    // their session is not visible on the bridge connection. Load it here
    // (no-op when already loaded). Resolution order: the explicit path from
    // sql_audit_nats_rw_path when set, else the bare name via the extension
    // directory (INSTALL nats_rw). Errors are logged — the publish below
    // surfaces a precise message if the function stays unavailable.
    try {
        auto load = con.Query(g_nats_rw_load_sql);
        if (load->HasError()) {
            fprintf(stderr, "bridge: LOAD nats_rw failed: %s\n",
                    load->GetError().c_str());
        }
        (void)load;
    } catch (const std::exception &e) {
        fprintf(stderr, "bridge: LOAD nats_rw exception: %s\n", e.what());
    } catch (...) {
    }

    // Process in batches bounded by both item count and SQL text size
    // (hex encoding is 2 chars per payload byte).
    bool rebind_retry = false;
    int64_t i = 0;
    while (i < count) {
        string sql = "SELECT * FROM nats_rw_publish_batch([";
        int64_t batch_start = i;
        for (; i < count && (i - batch_start) < BRIDGE_BATCH_SIZE; i++) {
            if (sql.size() + 2 * (size_t)payload_lens[i] + 64 > BRIDGE_MAX_SQL_BYTES
                && i > batch_start) {
                break; // would blow the SQL budget — flush current batch first
            }
            if (i > batch_start) sql += ", ";
            sql += "{'subject': '" + subj + "', 'payload': unhex('";
            const uint8_t *p = payloads[i];
            static const char *HEX = "0123456789abcdef";
            for (int64_t b = 0; b < payload_lens[i]; b++) {
                sql += HEX[p[b] >> 4];
                sql += HEX[p[b] & 0xF];
            }
            sql += "')}";
        }
        sql += "], secret_name := '" + secret +
               "', confirm := " + confirm_lit + ")";

        // Watchdog: interrupt if query exceeds timeout. Wake on completion
        // via condition_variable — a fixed sleep slice would add its full
        // latency to EVERY publish (100ms slice throttled throughput to
        // ~10 msg/s; the queue then backed up behind the consumer thread).
        auto done = std::make_shared<std::atomic<bool>>(false);
        auto done_mu = std::make_shared<std::mutex>();
        auto done_cv = std::make_shared<std::condition_variable>();
        auto mark_done = [done, done_mu, done_cv]() {
            {
                std::lock_guard<std::mutex> g(*done_mu);
                done->store(true);
            }
            done_cv->notify_all();
        };
        auto watchdog = std::thread([done, done_mu, done_cv, &con, timeout_sec]() {
            std::unique_lock<std::mutex> lk(*done_mu);
            bool finished = done_cv->wait_for(
                lk, std::chrono::seconds(timeout_sec),
                [&] { return done->load(); });
            if (!finished) {
                con.Interrupt();
            }
        });

        int32_t rc = 0;
        try {
            auto result = con.Query(sql);
            mark_done();
            if (result->HasError()) {
                snprintf(err_buf, err_len, "bridge: %s", result->GetError().c_str());
                rc = -1;
            }
            // Extract 'published' column from the single-row result
            auto chunk = result->Fetch();
            if (rc == 0 && chunk && chunk->size() > 0) {
                total_published += (int32_t)chunk->GetValue(0, 0).GetValue<int64_t>();
            }
        } catch (std::exception &e) {
            mark_done();
            snprintf(err_buf, err_len, "bridge exception: %s", e.what());
            rc = -1;
        }
        watchdog.join();
        if (rc != 0) {
            // Self-heal: when a NEWER database has been loaded in this
            // process, the bound connection may be poisoned (its owning
            // session closed — internals throw bad_weak_ptr) or lack the
            // function. Rebind once to the current database and retry.
            if (attempt == 0 && g_bridge_db != g_bridge_con_db) {
                RebindBridgeConnection();
                total_published = 0;
                rebind_retry = true;
                break; // leave the batch loop; the attempt loop retries
            }
            return rc;
        }
    } // batch loop

    if (rebind_retry) {
        continue; // attempt 2: BridgeConnection() binds to g_bridge_db
    }
    break; // success — leave the attempt loop
    } // attempt loop

    } catch (const std::exception &e) {
        snprintf(err_buf, err_len, "bridge outer exception: %s", e.what());
        return -1;
    } catch (...) {
        snprintf(err_buf, err_len, "bridge outer exception: unknown");
        return -1;
    }

    return total_published;
}

// ============================================================
// 5. Probe: is nats_rw_publish_batch available?
// ============================================================

extern "C" int32_t sql_audit_bridge_probe_function() {
    // NO SQL here: probing via a query on a poisoned connection (owning
    // session closed) hangs without a watchdog and froze the consumer for
    // good (proven: G13 stall). The honest signal we can give cheaply is
    // "a bridge connection bound to the CURRENT database exists"; actual
    // availability is proven by the next publish (which self-heals by
    // rebinding when the database changed).
    if (!g_bridge_db) return -1;
    std::lock_guard<std::mutex> lock(g_bridge_con_mu);
    if (g_bridge_rebind_pending.exchange(false)
        && g_bridge_con && g_bridge_db != g_bridge_con_db) {
        RebindBridgeConnection();
    }
    return (g_bridge_con && g_bridge_con_db == g_bridge_db) ? 0 : -1;
}

// ============================================================
// 6. Try to auto-load nats_rw extension
// ============================================================

extern "C" int32_t sql_audit_bridge_try_load_nats_rw() {
    if (!g_bridge_db) return -1;
    // For now, just probe — auto-load requires extension infrastructure
    // that may not be available in all DuckDB builds. Users should LOAD
    // nats_rw explicitly before using mode=nats/both.
    return sql_audit_bridge_probe_function();
}

} // namespace duckdb
