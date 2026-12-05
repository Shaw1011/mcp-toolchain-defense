"""Per-user shared session state, so several proxy processes (one per MCP server) share one session.

sqlite in WAL mode. If the file cannot be used we fall back to an in-memory db: a degraded but still
correct single-process session beats failing the tool call."""
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

LABEL_TTL = 1800     # a label (private data seen / injection seen) fades 30 min after it was last seen
FP_TTL = 7200
FP_CAP = 300_000


def state_dir() -> Path:
    if os.environ.get("MCPDEFENSE_HOME"):
        base = Path(os.environ["MCPDEFENSE_HOME"])
    elif sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "mcpdefense"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "mcpdefense"
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "mcpdefense"
    base.mkdir(parents=True, exist_ok=True)
    return base


_SCHEMA = """
CREATE TABLE IF NOT EXISTS label(s TEXT, k TEXT, ts REAL, src TEXT, PRIMARY KEY(s, k));
CREATE TABLE IF NOT EXISTS fp(s TEXT, kind TEXT, h INTEGER, ts REAL, PRIMARY KEY(s, kind, h));
CREATE TABLE IF NOT EXISTS ok(s TEXT, sig TEXT, ts REAL, PRIMARY KEY(s, sig));
CREATE TABLE IF NOT EXISTS tool(s TEXT, name TEXT, server TEXT, dh TEXT, ts REAL, PRIMARY KEY(s, name, server));
"""


class State:
    def __init__(self, session="default", path=None):
        self.s, self.degraded, self.lock, self.n = session, False, threading.RLock(), 0
        try:
            self.db = self._open(str(path or state_dir() / "state.db"))
        except Exception:
            self.db, self.degraded = self._open(":memory:"), True

    @staticmethod
    def _open(p):
        db = sqlite3.connect(p, timeout=2.0, isolation_level=None, check_same_thread=False)
        if p != ":memory:":
            db.execute("PRAGMA journal_mode=WAL")
        db.executescript(_SCHEMA)
        return db

    def _x(self, sql, args=()):
        with self.lock:
            try:
                return self.db.execute(sql, args).fetchall()
            except sqlite3.Error:
                if self.degraded:
                    raise
                self.db, self.degraded = self._open(":memory:"), True
                return self.db.execute(sql, args).fetchall()

    def _many(self, sql, rows):
        with self.lock:
            for attempt in (0, 1):
                try:
                    self.db.execute("BEGIN")
                    self.db.executemany(sql, rows)
                    self.db.execute("COMMIT")
                    return
                except sqlite3.Error:
                    try:
                        self.db.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    if attempt or self.degraded:
                        raise
                    self.db, self.degraded = self._open(":memory:"), True

    # labels: "P" = private data seen, "U" = untrusted instruction-like text seen
    def label(self, k, ttl=LABEL_TTL):
        r = self._x("SELECT ts, src FROM label WHERE s=? AND k=?", (self.s, k))
        return (r[0][0], r[0][1]) if r and time.time() - r[0][0] <= ttl else None

    def set_label(self, k, src):
        self._x("INSERT OR REPLACE INTO label VALUES(?,?,?,?)", (self.s, k, time.time(), src))

    # content fingerprints of secrets / sensitive reads (hashes only, never the text)
    def has_fps(self):
        return bool(self._x("SELECT 1 FROM fp WHERE s=? AND ts>? LIMIT 1", (self.s, time.time() - FP_TTL)))

    def add_fps(self, kind, hashes):
        now = time.time()
        rows = [(self.s, kind, h, now) for h in hashes]
        if not rows:
            return
        self._many("INSERT OR REPLACE INTO fp VALUES(?,?,?,?)", rows)
        self.n += 1
        if self.n % 50 == 0:
            self._prune()

    def hits(self, kind, hashes):
        hs, n = list(hashes), 0
        for i in range(0, len(hs), 400):
            c = hs[i:i + 400]
            n += self._x("SELECT COUNT(*) FROM fp WHERE s=? AND kind=? AND ts>? AND h IN (%s)" % ",".join("?" * len(c)),
                         (self.s, kind, time.time() - FP_TTL, *c))[0][0]
        return n

    def _prune(self):
        now = time.time()
        self._x("DELETE FROM fp WHERE ts<?", (now - FP_TTL,))
        self._x("DELETE FROM label WHERE ts<?", (now - LABEL_TTL,))
        self._x("DELETE FROM ok WHERE ts<?", (now - LABEL_TTL,))
        c = self._x("SELECT COUNT(*) FROM fp")[0][0]
        if c > FP_CAP:     # evict the oldest, never refuse the newest
            self._x("DELETE FROM fp WHERE rowid IN (SELECT rowid FROM fp ORDER BY ts LIMIT ?)", (c - FP_CAP * 9 // 10,))

    # calls the human already approved
    def approve(self, sig):
        self._x("INSERT OR REPLACE INTO ok VALUES(?,?,?)", (self.s, sig, time.time()))

    def approved(self, sig):
        r = self._x("SELECT ts FROM ok WHERE s=? AND sig=?", (self.s, sig))
        return bool(r) and time.time() - r[0][0] <= LABEL_TTL

    # tool inventory across servers: description changes (rug pull) and name collisions (shadowing)
    def note_tool(self, name, server, dh):
        prev = self._x("SELECT dh FROM tool WHERE s=? AND name=? AND server=?", (self.s, name, server))
        others = [r[0] for r in self._x("SELECT server FROM tool WHERE s=? AND name=? AND server<>? AND ts>?",
                                        (self.s, name, server, time.time() - LABEL_TTL))]
        self._x("INSERT OR REPLACE INTO tool VALUES(?,?,?,?,?)", (self.s, name, server, dh, time.time()))
        return (prev[0][0] if prev else None), others
