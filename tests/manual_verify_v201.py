#!/usr/bin/env python3
"""sql_audit v2.0.1 手工验证包 — 供独立复核的端到端用例。

每个用例对应一项修复声明（D1/D2/D3 债务 + 验证途中发现的缺陷），
自带判定与可观测预期。运行方式见文件尾部的 USAGE。

用法（linux / minis）:
  SQL_AUDIT_EXT=/path/sql_audit.duckdb_extension \
  SQL_AUDIT_NATSRW=/path/nats_rw.duckdb_extension \
  python3 tests/manual_verify_v201.py

用法（Windows，路径用正斜杠）:
  set SQL_AUDIT_EXT=E:/.../sql_audit.duckdb_extension
  set SQL_AUDIT_NATSRW=E:/.../nats_rw.duckdb_extension
  python tests/manual_verify_v201.py

前提：本机 NATS server 可达（默认 nats://localhost:4222，可用 MV_NATS_URL 覆盖）。
"""
import duckdb, os, sys, time, json, shutil, socket, struct, threading, subprocess, platform

EXT = os.environ.get("SQL_AUDIT_EXT", "")
NATSRW = os.environ.get("SQL_AUDIT_NATSRW", "")
NATS_URL = os.environ.get("MV_NATS_URL", "nats://localhost:4222")
ROOT = os.environ.get("MV_ROOT",
    ("E:/tmp/mv_v201" if os.name == "nt" else "/root/.duckdb/mv_v201"))
IS_WIN = os.name == "nt"

R = {}
def verdict(tid, ok, note=""):
    R[tid] = bool(ok)
    print("[MV-%s] %s %s" % (tid, "PASS" if ok else "FAIL", note))

def cfg():
    return {"allow_unsigned_extensions": True, "allow_extensions_metadata_mismatch": True}

def fresh():
    c = duckdb.connect(":memory:", config=cfg())
    c.execute("LOAD '%s'" % EXT)
    return c

def nats_on(c, url, secret="mvs"):
    c.execute("LOAD '%s'" % NATSRW)
    c.execute("CREATE OR REPLACE SECRET %s (TYPE nats_rw, URL '%s')" % (secret, url))
    c.execute("SET GLOBAL sql_audit_nats_secret_name='%s'" % secret)
    c.execute("SET GLOBAL sql_audit_nats_rw_path='%s'" % NATSRW)

def health(c):
    return c.execute("SELECT * FROM sql_audit_health()").fetchone()

def records(d):
    out = []
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        if f.endswith(".jsonl"):
            for line in open(os.path.join(d, f), encoding="utf-8"):
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        pass
    return out

def drain(c, timeout=15):
    dl = time.time() + timeout
    while time.time() < dl:
        if health(c)[2] == 0:
            return True
        time.sleep(0.2)
    return False

class Sub:
    """最小 NATS 订阅者（raw TCP，独立于被测扩展）。"""
    def __init__(self, subject):
        host, port = "127.0.0.1", 4222
        if ":" in NATS_URL.split("//")[1]:
            h, p = NATS_URL.split("//")[1].split(":")
            host, port = h, int(p)
        self.s = socket.create_connection((host, port), timeout=5)
        self.f = self.s.makefile("rb")
        self.f.readline()  # INFO
        self.s.sendall(b'CONNECT {"verbose":false}\r\nSUB %s 1\r\nPING\r\n'
                       % subject.encode())
        while b"PONG" not in self.f.readline():
            pass
    def recv(self, timeout=8.0):
        self.s.settimeout(timeout)
        msgs = []
        try:
            while True:
                line = self.f.readline()
                if not line:
                    break
                if line.startswith(b"MSG"):
                    size = int(line.split()[-1])
                    msgs.append(self.f.read(size + 2)[:size])
        except socket.timeout:
            pass
        return msgs
    def close(self):
        try: self.s.close()
        except Exception: pass

# ============================================================
print("=" * 66)
print(" sql_audit v2.0.1 manual verification")
print(" EXT=%s\n NATSRW=%s\n NATS=%s ROOT=%s win=%s"
      % (EXT, NATSRW, NATS_URL, ROOT, IS_WIN))
print("=" * 66)

# --- M0 preflight -------------------------------------------------
ok_ext = bool(EXT) and os.path.exists(EXT)
ok_rw = bool(NATSRW) and os.path.exists(NATSRW)
try:
    _h, _p = NATS_URL.split("//")[1].split(":") if ":" in NATS_URL.split("//")[1] else ("127.0.0.1", "4222")
    _s = socket.create_connection((_h, int(_p)), timeout=3); _s.close()
    ok_nats = True
except Exception:
    ok_nats = False
verdict("0-preflight", ok_ext and ok_rw and ok_nats,
        "ext=%s natsrw=%s nats=%s" % (ok_ext, ok_rw, ok_nats))
if not (ok_ext and ok_rw and ok_nats):
    sys.exit(2)

shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT, exist_ok=True)

# --- M1 已删除设置面（D1）------------------------------------------
c = fresh()
removed_ok = False
try:
    c.execute("SET GLOBAL sql_audit_nats_url='nats://localhost:4222'")
except duckdb.Error as e:
    removed_ok = "unrecognized configuration parameter" in str(e)
nats_on(c, NATS_URL)
c.execute("SET GLOBAL sql_audit_mode='both'")
c.execute("SELECT 1")   # exercise the secret workflow once
c.execute("SET GLOBAL sql_audit_mode='local'")  # don't bleed into later cases
c.close()
verdict("1-settings", removed_ok,
        "sql_audit_nats_url rejected=%s; secret_name+secret flow ok" % removed_ok)

# --- M2 路径切换 + 密钥创建（缺陷#1：Windows RNG）------------------
D2 = ROOT + "/m2"
c = fresh()
c.execute("SET GLOBAL sql_audit_path='%s'" % D2)
for i in range(5):
    c.execute("SELECT %d" % i)
time.sleep(1.0)
v = c.execute("SELECT * FROM sql_audit_verify()").fetchone()
recs = records(D2)
c.close()
verdict("2-pathswitch", len(recs) >= 5 and os.path.exists(D2 + "/chain.key") and v[0] == True,
        "records=%d chain.key=%s verify=%s" % (len(recs), os.path.exists(D2 + "/chain.key"), v[0]))

# --- M3 并发路径切换不死锁（缺陷#6：锁序）--------------------------
# 子进程内：后台线程持续写语句，主线程反复切换 sql_audit_path。
# 修复前：消费者持 engine 锁等 flock、SET 持 flock 等 engine 锁 → 死锁挂起。
probe = ROOT + "/m3_probe.py"
_inner_lines = [
    'import duckdb, threading, sys',
    'EXTP = sys.argv[1]',
    "CFG = {'allow_unsigned_extensions': True, 'allow_extensions_metadata_mismatch': True}",
    "cb = duckdb.connect(':memory:', config=CFG)   # writer: own connection",
    'cb.execute("LOAD @Q@" + EXTP + "@Q@")',
    "cm = duckdb.connect(':memory:', config=CFG)   # switcher: own connection",
    'cm.execute("LOAD @Q@" + EXTP + "@Q@")',
    'stop = [False]',
    'def w():',
    '    i = 0',
    '    while not stop[0]:',
    "        cb.execute('SELECT ' + str(i)); i += 1",
    't = threading.Thread(target=w, daemon=True); t.start()',
    'for k in range(10):',
    '    cm.execute("SET GLOBAL sql_audit_path=@PA@")',
    "    cm.execute('SELECT 1')",
    '    cm.execute("SET GLOBAL sql_audit_path=@PB@")',
    "    cm.execute('SELECT 2')",
    'stop[0] = True; t.join(15)',
    'cb.close(); cm.close()',
    'print(@Q@M3_INNER_OK@Q@ if not t.is_alive() else @Q@M3_INNER_HANG@Q@)',
]
_Q = chr(39)  # single quote, kept out of the literals above
inner = chr(10).join(_inner_lines)
inner = (inner.replace("@Q@", _Q)
          .replace("@PA@", _Q + ROOT + "/m3_a" + _Q)
          .replace("@PB@", _Q + ROOT + "/m3_b" + _Q))
with open(probe, "w", encoding="utf-8") as f:
    f.write(inner)
env = dict(os.environ)
try:
    out = subprocess.run([sys.executable, "-I", probe, EXT], capture_output=True,
                         text=True, timeout=90, env=env)
    ok3 = "M3_INNER_OK" in out.stdout and out.returncode == 0
    note3 = out.stdout.strip()[:40] or ("rc=%d" % out.returncode)
except subprocess.TimeoutExpired:
    ok3, note3 = False, "TIMEOUT>90s"
verdict("3-lockorder", ok3, note3)

# --- M4 常规记录字节精确到达（缺陷#7：单一 hex 层）------------------
D4 = ROOT + "/m4"
c = fresh()
c.execute("SET GLOBAL sql_audit_path='%s'" % D4)
nats_on(c, NATS_URL)
c.execute("SET GLOBAL sql_audit_nats_subject='mv4.e2e'")
c.execute("SET GLOBAL sql_audit_mode='both'")
sub = Sub("mv4.e2e")
time.sleep(0.3)
c.execute("SELECT 'plain-' || 41")
time.sleep(2.0)
msgs = sub.recv(3.0)
drain(c)
local = [r for r in records(D4) if r.get("query", "").startswith("SELECT 'plain-")]
c.close(); sub.close()
plain = [m for m in msgs if m[:1] == b"{"]
ok4 = False; note4 = "received=%d plain-json=%d local=%d" % (len(msgs), len(plain), len(local))
if plain and local:
    try:
        rec = json.loads(plain[-1])
        ok4 = (rec.get("seq") == local[-1].get("seq")
               and rec.get("entry_hmac") == local[-1].get("entry_hmac"))
        note4 += " hmac-match=%s" % ok4
    except Exception as e:
        note4 += " parse-err=%s" % e
verdict("4-byteexact", ok4, note4)

# --- M5 超长分段 E2E（D3 + BR-D04-lite 引号/反斜杠字节精确）--------
D5 = ROOT + "/m5"
c = fresh()
c.execute("SET GLOBAL sql_audit_path='%s'" % D5)
nats_on(c, NATS_URL)
c.execute("SET GLOBAL sql_audit_nats_subject='mv5.e2e'")
c.execute("SET GLOBAL sql_audit_mode='both'")
c.execute("SELECT 1")
time.sleep(1.0)
sub = Sub("mv5.e2e")
BIG = "It''s a \\x41 M" + "M" * 2100000   # SQL 内含 '' 与字面反斜杠
c.execute("SELECT '%s'" % BIG)
time.sleep(3.0)
msgs = sub.recv(8.0)
drain(c)
c.close(); sub.close()
seg = [m for m in msgs if m[:8] == b"SQLASEG1"]
reas = None
groups = {}
for m in seg:
    sid, idx, total = struct.unpack(">IHH", m[8:16])
    groups.setdefault(sid, {})[idx] = m[16:]
for sid, parts in groups.items():
    if len(parts) == max(parts):
        reas = b"".join(parts[i] for i in range(1, max(parts) + 1))
local = [r for r in records(D5) if r.get("query_len", 0) > 2000000]
ok5 = False; note5 = "frames=%d reassembled=%s local=%d" % (len(seg), reas is not None, len(local))
if reas and local:
    rec = json.loads(reas)
    q = rec.get("query", "")
    ok5 = (rec.get("seq") == local[0].get("seq")
           and rec.get("entry_hmac") == local[0].get("entry_hmac")
           and q.startswith("SELECT 'It''s a \\x41 M"))
    note5 += " seq/hmac/prefix-match=%s" % ok5
verdict("5-segmentation", ok5, note5)

# --- M6 超长后无级联 + 降级兜底 + 重绑恢复（D3 级联 + 缺陷#5）------
D6 = ROOT + "/m6"
c = fresh()
c.execute("SET GLOBAL sql_audit_path='%s'" % D6)
nats_on(c, NATS_URL)
c.execute("SET GLOBAL sql_audit_nats_subject='mv6.e2e'")
c.execute("SET GLOBAL sql_audit_mode='both'")
c.execute("SELECT '%s'" % ("K" * 2100000))
c.execute("SELECT 2")
time.sleep(3.0)
h_ok = health(c)
# 降级：死 URL（同名 secret 替换内容）
c.execute("CREATE OR REPLACE SECRET mvs (TYPE nats_rw, URL 'nats://127.0.0.1:19999')")
for i in range(3):
    c.execute("SELECT 60%d" % i)
time.sleep(2.0)
h_deg = health(c)
recs_deg = records(D6)
# 恢复：新 secret 名（触发重绑，绕开 30s 冷却）
c.execute("CREATE OR REPLACE SECRET mvs2 (TYPE nats_rw, URL '%s')" % NATS_URL)
c.execute("SET GLOBAL sql_audit_nats_secret_name='mvs2'")
c.execute("SET GLOBAL sql_audit_nats_rw_path='%s'" % NATSRW)
for i in range(3):
    c.execute("SELECT 70%d" % i)
time.sleep(3.0)
t_rec = time.time() + 10
while time.time() < t_rec:
    h_rec = health(c)
    if h_rec[6] >= 3:
        break
    time.sleep(0.3)
recs_after = records(D6)
c.close()
ok6 = (h_ok[6] >= 2 and h_ok[7] == 0            # 大记录+follow-up 都发布、无错
       and h_deg[7] >= 1 and len(recs_deg) >= 8  # 降级期本地仍在落盘
       and h_rec[6] >= 3 and len(recs_after) > len(recs_deg))  # 重绑后恢复
verdict("6-degrade-recover", ok6,
        "pub=%d err=%d -> degraded err=%d local=%d -> recovered pub=%d" % (
            h_ok[6], h_ok[7], h_deg[7], h_deg[3], h_rec[6]))

# --- M7 发布吞吐（缺陷#4：watchdog）--------------------------------
D7 = ROOT + "/m7"
c = fresh()
c.execute("SET GLOBAL sql_audit_path='%s'" % D7)
nats_on(c, NATS_URL)
c.execute("SET GLOBAL sql_audit_nats_subject='mv7.e2e'")
c.execute("SET GLOBAL sql_audit_mode='both'")
c.execute("SELECT 0")
time.sleep(1.0)
base = health(c)[6]
t0 = time.time()
for i in range(100):
    c.execute("SELECT %d" % (1000 + i))
target = base + 100
while health(c)[6] < target and time.time() - t0 < 30:
    time.sleep(0.2)
dt = time.time() - t0
rate = 100 / dt if dt > 0 else 0
c.close()
verdict("7-throughput", rate >= 20, "rate=%.0f msg/s (pre-fix ~8.5; threshold 20)" % rate)

# --- M8 并行连接 thread_local（D2 / BR-C1）-------------------------
D8 = ROOT + "/m8"
ca = fresh()
ca.execute("SET GLOBAL sql_audit_path='%s'" % D8)
nats_on(ca, NATS_URL)
ca.execute("SET GLOBAL sql_audit_nats_subject='mv8.e2e'")
ca.execute("SET GLOBAL sql_audit_mode='both'")
def b_thread():
    cb = duckdb.connect(":memory:", config=cfg())
    cb.execute("LOAD '%s'" % EXT)
    cb.execute("SET GLOBAL sql_audit_path='%s'" % D8)
    for i in range(300):
        cb.execute("SELECT %d" % i)
    cb.close()
tb = threading.Thread(target=b_thread)
tb.start()
for i in range(100):
    ca.execute("SELECT %d" % (9000 + i))
tb.join()
drain(ca, 20)
want = {"SELECT %d" % i for i in range(300)}
got = sum(1 for r in records(D8) if r.get("query") in want)
v8 = ca.execute("SELECT * FROM sql_audit_verify()").fetchone()
ca.close()
verdict("8-parallel", got == 300 and v8[0] == True, "B audited %d/300 chain=%s" % (got, v8[0]))

# --- M9 平台权限位（Windows=已文档边界；Linux=必须 700/600）---------
dmode = oct(os.stat(D2).st_mode)[-3:]
_jl = sorted((f for f in os.listdir(D2) if f.endswith(".jsonl")),)
fmode = oct(os.stat(os.path.join(D2, _jl[0])).st_mode)[-3:] if _jl else "n/a"
if IS_WIN:
    verdict("9-perms", True, "win boundary documented: dir=%s file=%s (expect 777/666)" % (dmode, fmode))
else:
    verdict("9-perms", dmode == "700" and fmode == "600", "dir=%s file=%s" % (dmode, fmode))

# --- M10 C-series split（CONN -> conn-*.jsonl + <subject>.conn）-----
D10 = ROOT + "/m10"
c = fresh()
c.execute("SET GLOBAL sql_audit_path='%s'" % D10)
nats_on(c, NATS_URL)
c.execute("SET GLOBAL sql_audit_nats_subject='mv10.e2e'")
c.execute("SET GLOBAL sql_audit_mode='both'")
sub_main = Sub("mv10.e2e")
sub_conn = Sub("mv10.e2e.conn")
time.sleep(0.3)
c.execute("SELECT sql_audit_authn_chain('m10c', 'tok', 'v')").fetchone()
c.execute("SELECT 10")
time.sleep(2.5)
msgs_main = sub_main.recv(4.0)
msgs_conn = sub_conn.recv(4.0)
drain(c)
v10 = c.execute("SELECT * FROM sql_audit_verify()").fetchone()
c.close(); sub_main.close(); sub_conn.close()
crecs = [json.loads(m) for m in msgs_conn if m[:1] == b"{"]
conn_local = [r for r in records(D10) if r.get("record_type") == "CONN"]
audit_has_conn = any(r.get("record_type") == "CONN" for r in records(D10)
                     if True)  # records() reads all prefixes; split by file:
conn_files = [f for f in os.listdir(D10) if f.startswith("conn-")]
audit_conns = 0
for f in os.listdir(D10):
    if f.startswith("audit-") and f.endswith(".jsonl"):
        for line in open(os.path.join(D10, f), encoding="utf-8"):
            if '"record_type":"CONN"' in line or '"record_type": "CONN"' in line:
                audit_conns += 1
crossed = [m for m in msgs_main if b'"record_type":"CONN"' in m or b'"record_type": "CONN"' in m]
hmac_ok = bool(crecs) and bool(conn_local) and crecs[0].get("entry_hmac") == conn_local[0].get("entry_hmac")
ok10 = (len(conn_files) >= 1 and audit_conns == 0 and len(crossed) == 0
        and hmac_ok and v10[0] == True and v10[5] == True)
verdict("10-cseries-split", ok10,
        "conn-files=%d audit-CONNs=%d crossed=%d hmac=%s s_ok=%s c_ok=%s" % (
            len(conn_files), audit_conns, len(crossed), hmac_ok, v10[0], v10[5]))

# --- summary -------------------------------------------------------
p = sum(1 for v in R.values() if v)
f = sum(1 for v in R.values() if not v)
print("=" * 66)
print("  MV RESULT: PASS=%d FAIL=%d TOTAL=%d" % (p, f, p + f))
for k, v in sorted(R.items()):
    print("    %s  MV-%s" % ("PASS" if v else "FAIL", k))
print("=" * 66)
sys.exit(0 if f == 0 else 1)
