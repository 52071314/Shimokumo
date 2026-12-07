"""SQLite 存储层 —— 纯标准库 sqlite3，零外部依赖。

表结构与 skill 的 references/architecture.md 一致：
accounts / otps / sessions / sites / settings / decisions / assets / challenges
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS accounts(
  id TEXT PRIMARY KEY, email TEXT UNIQUE, email_verified_at TEXT,
  role TEXT DEFAULT 'user', created_at TEXT, disabled INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS otps(
  id TEXT PRIMARY KEY, email TEXT, purpose TEXT, code_sha256 TEXT,
  issued_at INTEGER, expires_at INTEGER, attempts INTEGER DEFAULT 0,
  consumed_at INTEGER, last_sent_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_otps_email ON otps(email, purpose);
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, account_id TEXT, token_sha256 TEXT, ip TEXT,
  ua_hash TEXT, created_at INTEGER, expires_at INTEGER, revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS sites(
  id TEXT PRIMARY KEY, host TEXT, site_key_sha256 TEXT,
  owner_account_id TEXT, upstream TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS settings(
  scope TEXT, key TEXT, value TEXT, updated_at INTEGER,
  PRIMARY KEY(scope, key)
);
CREATE TABLE IF NOT EXISTS decisions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, site TEXT, ip TEXT, ip_cidr TEXT,
  asn INTEGER, ip_purity INTEGER, proxy_purity INTEGER, action TEXT, rule TEXT,
  challenge_mode TEXT, latency_ms REAL, ua_hash TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_dec_ts ON decisions(ts);
CREATE INDEX IF NOT EXISTS idx_dec_cidr ON decisions(ip_cidr);
CREATE INDEX IF NOT EXISTS idx_dec_action ON decisions(action, ts);
CREATE TABLE IF NOT EXISTS assets(
  id TEXT PRIMARY KEY, kind TEXT, filename TEXT, sha256 TEXT, bytes INTEGER,
  width INTEGER, height INTEGER, uploaded_by TEXT, uploaded_at TEXT
);
CREATE TABLE IF NOT EXISTS challenges(
  id TEXT PRIMARY KEY, site TEXT, session_id TEXT, csr_pubkey TEXT,
  challenge_hash TEXT, difficulty INTEGER, mode TEXT, issued_at INTEGER,
  expires_at INTEGER, consumed INTEGER DEFAULT 0, verify_attempts INTEGER DEFAULT 0,
  client_ip TEXT, detail TEXT
);
"""


class Store:
    def __init__(self, dsn: str):
        p = Path(dsn)
        p.parent.mkdir(parents=True, exist_ok=True)
        self.dsn = str(p)
        self._local = threading.local()
        self._write_lock = threading.Lock()
        with self._conn() as conn:
            conn.executescript(SCHEMA)
            conn.commit()

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.dsn, timeout=10, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return conn

    def execute(self, sql: str, params=()) -> sqlite3.Cursor:
        with self._write_lock:
            conn = self._conn()
            cur = conn.execute(sql, params)
            conn.commit()
            return cur

    def query(self, sql: str, params=()) -> List[sqlite3.Row]:
        return list(self._conn().execute(sql, params).fetchall())

    def one(self, sql: str, params=()):
        return self._conn().execute(sql, params).fetchone()

    # ---- settings ----
    def get_setting(self, key: str, scope: str = "global", default=None):
        r = self.one("SELECT value FROM settings WHERE scope=? AND key=?", (scope, key))
        if r is None:
            return default
        try:
            return json.loads(r["value"])
        except Exception:
            return r["value"]

    def set_setting(self, key: str, value, scope: str = "global"):
        self.execute("INSERT OR REPLACE INTO settings(scope,key,value,updated_at) VALUES(?,?,?,?)",
                     (scope, key, json.dumps(value, ensure_ascii=False), int(time.time())))

    def all_settings(self, scope: str = "global") -> Dict[str, Any]:
        return {r["key"]: json.loads(r["value"]) for r in
                self.query("SELECT key,value FROM settings WHERE scope=?", (scope,))}

    # ---- decisions ----
    def add_decision(self, rec: Dict[str, Any]):
        self.execute(
            "INSERT INTO decisions(ts,site,ip,ip_cidr,asn,ip_purity,proxy_purity,action,rule,challenge_mode,latency_ms,ua_hash,detail) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rec.get("ts"), rec.get("site"), rec.get("ip"), rec.get("ip_cidr"),
             rec.get("asn"), rec.get("ip_purity"), rec.get("proxy_purity"),
             rec.get("action"), rec.get("rule"), rec.get("challenge_mode"),
             rec.get("latency_ms"), rec.get("ua_hash"), json.dumps(rec, ensure_ascii=False)),
        )

    def decisions(self, action=None, cidr=None, limit=50, before_id=None):
        sql = "SELECT * FROM decisions WHERE 1=1"
        params: List[Any] = []
        if action:
            sql += " AND action=?"; params.append(action)
        if cidr:
            sql += " AND ip_cidr LIKE ?"; params.append(cidr.replace("/24", "") + "%")
        if before_id:
            sql += " AND id < ?"; params.append(before_id)
        sql += " ORDER BY id DESC LIMIT ?"; params.append(limit)
        return self.query(sql, tuple(params))

    def overview(self):
        today = time.strftime("%Y-%m-%d", time.localtime()) + "%"
        total = self.one("SELECT COUNT(*) c FROM decisions WHERE ts LIKE ?", (today,))["c"]
        blocked = self.one("SELECT COUNT(*) c FROM decisions WHERE ts LIKE ? AND action='BLOCK'", (today,))["c"]
        passed = self.one("SELECT COUNT(*) c FROM decisions WHERE ts LIKE ? AND action='PASS'", (today,))["c"]
        top = self.query(
            "SELECT ip_cidr, COUNT(*) c, AVG(ip_purity) avg_p FROM decisions "
            "WHERE ts LIKE ? GROUP BY ip_cidr ORDER BY c DESC LIMIT 5", (today,))
        return {"today_requests": total, "today_blocked": blocked, "today_passed": passed,
                "pass_rate": round(passed / total * 100, 1) if total else 0.0,
                "top_cidrs": [dict(r) for r in top]}

    # ---- challenges ----
    def add_challenge(self, rec: Dict[str, Any]):
        self.execute(
            "INSERT OR REPLACE INTO challenges(id,site,session_id,csr_pubkey,challenge_hash,difficulty,mode,issued_at,expires_at,consumed,verify_attempts,client_ip,detail) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rec["id"], rec["site"], rec["session_id"], rec["csr_pubkey"],
             rec["challenge_hash"], rec["difficulty"], rec["mode"], rec["issued_at"],
             rec["expires_at"], 0, 0, rec.get("client_ip"), json.dumps(rec, ensure_ascii=False)),
        )

    def get_challenge(self, cid: str):
        return self.one("SELECT * FROM challenges WHERE id=?", (cid,))

    def consume_challenge(self, cid: str):
        self.execute("UPDATE challenges SET consumed=1 WHERE id=?", (cid,))

    def bump_verify_attempts(self, cid: str) -> int:
        with self._write_lock:
            conn = self._conn()
            conn.execute("UPDATE challenges SET verify_attempts=verify_attempts+1 WHERE id=?", (cid,))
            conn.commit()
        r = self.one("SELECT verify_attempts FROM challenges WHERE id=?", (cid,))
        return r["verify_attempts"] if r else 0
