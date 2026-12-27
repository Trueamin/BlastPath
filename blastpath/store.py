"""Thread-safe SQLite3 WAL snapshot store for BlastPath topologies and patch campaigns."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    topology_id TEXT NOT NULL,
    breach_pct REAL NOT NULL,
    patched_count INTEGER NOT NULL,
    created_at REAL NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snap_ts ON snapshots(created_at DESC);
"""


class SnapshotStore:
    def __init__(self, path: str = "blastpath.db", journal_mode: Optional[str] = None) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        req_mode = (journal_mode or os.environ.get("BLASTPATH_SQLITE_JOURNAL") or "WAL").strip().upper()
        if req_mode not in ("WAL", "DELETE", "TRUNCATE", "MEMORY", "OFF"):
            req_mode = "WAL"
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=5000;")
            try:
                self._conn.execute(f"PRAGMA journal_mode={req_mode};")
            except sqlite3.OperationalError:
                self._conn.execute("PRAGMA journal_mode=DELETE;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save(self, name: str, analysis: Dict[str, Any], snap_id: Optional[str] = None) -> str:
        sid = snap_id or ("bp_" + uuid.uuid4().hex[:8])
        m = analysis["metrics"]
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO snapshots(id, name, topology_id, breach_pct, patched_count, created_at, payload_json) VALUES(?, ?, ?, ?, ?, ?, ?)",
                (sid, name[:80], analysis["topology"]["id"], float(m["breach_pct"]), int(m["patched_edges"]), time.time(), json.dumps(analysis)),
            )
            self._conn.commit()
        return sid

    def list_recent(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, name, topology_id, breach_pct, patched_count, created_at FROM snapshots ORDER BY created_at DESC LIMIT ?",
                (max(1, min(100, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]
