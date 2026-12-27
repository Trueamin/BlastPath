"""Hardened localhost HTTP API & static War-Room server for BlastPath."""

from __future__ import annotations

import json
import mimetypes
import os
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional

from . import __version__
from .algorithms import analyze_graph, compute_diff
from .exporters import (
    export_graphviz_dot,
    export_markdown_report,
    export_mermaid,
    export_remediation_csv,
    export_sarif,
)
from .graph import AttackGraph
from .store import SnapshotStore
from .topologies import get_topology, list_topologies

WEB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web"))
MAX_JSON_BYTES = 2 * 1024 * 1024

MIME_EXTRA = {
    ".svg": "image/svg+xml",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
}


def _safe_static_path(url_path: str) -> Optional[str]:
    clean = url_path.split("?", 1)[0].split("#", 1)[0]
    if clean in ("/", ""):
        clean = "/index.html"
    rel = os.path.normpath(urllib.parse.unquote(clean).lstrip("/" + chr(92)))
    if rel.startswith("..") or os.path.isabs(rel):
        return None
    full = os.path.abspath(os.path.join(WEB_DIR, rel))
    if not (full == WEB_DIR or full.startswith(WEB_DIR + os.sep)):
        return None
    if not os.path.isfile(full):
        return None
    return full


class BlastPathState:
    def __init__(self, store: SnapshotStore, graph: AttackGraph, budget_hours: float = 16.0, k_paths: int = 8, sim_runs: int = 1200) -> None:
        self.store = store
        self._lock = threading.RLock()
        self.budget_hours = float(budget_hours)
        self.k_paths = int(k_paths)
        self.sim_runs = int(sim_runs)
        self.graph: AttackGraph = graph
        self.baseline: Dict[str, Any] = analyze_graph(graph, k_paths=k_paths, sim_runs=sim_runs, budget_hours=budget_hours, include_optimizer=True)
        self.current: Dict[str, Any] = self.baseline
        self.store.save(f"{graph.name} (baseline)", self.baseline, snap_id=f"base_{graph.id}")

    def recompute(self, include_optimizer: bool = True) -> Dict[str, Any]:
        with self._lock:
            self.current = analyze_graph(
                self.graph, k_paths=self.k_paths, sim_runs=self.sim_runs,
                budget_hours=self.budget_hours, include_optimizer=include_optimizer,
            )
            return self.payload()

    def load_graph(self, new_graph: AttackGraph) -> Dict[str, Any]:
        with self._lock:
            self.graph = new_graph
            self.baseline = analyze_graph(
                new_graph.clone(), k_paths=self.k_paths, sim_runs=self.sim_runs,
                budget_hours=self.budget_hours, include_optimizer=True,
            )
            self.current = analyze_graph(
                new_graph, k_paths=self.k_paths, sim_runs=self.sim_runs,
                budget_hours=self.budget_hours, include_optimizer=True,
            )
            return self.payload()

    def payload(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "version": __version__,
                "topologies": list_topologies(),
                "budget_hours": self.budget_hours,
                "baseline": self.baseline,
                "analysis": self.current,
                "diff": compute_diff(self.baseline, self.current),
                "snapshots": self.store.list_recent(10),
            }


class _BPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler_cls, state: BlastPathState):
        self.state = state
        super().__init__(addr, handler_cls)


class BlastPathHandler(BaseHTTPRequestHandler):
    server_version = f"BlastPath/{__version__}"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _sec_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self';",
        )

    def _send(self, status: int, body: bytes, ctype: str, extra: Optional[dict] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._sec_headers()
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: Dict[str, Any]) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        if length > MAX_JSON_BYTES:
            raise ValueError("Payload exceeds 2 MB limit.")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        st: BlastPathState = self.server.state  # type: ignore[attr-defined]

        if parsed.path == "/api/health":
            self._json(HTTPStatus.OK, {"ok": True, "service": "BlastPath", "version": __version__})
            return

        if parsed.path == "/api/state":
            self._json(HTTPStatus.OK, st.payload())
            return

        if parsed.path == "/api/export":
            fmt = (qs.get("format") or ["json"])[0].lower()
            cur = st.current
            if fmt == "mmd":
                self._send(HTTPStatus.OK, export_mermaid(cur).encode("utf-8"), "text/plain; charset=utf-8",
                           extra={"Content-Disposition": 'attachment; filename="blastpath.mmd"'})
                return
            if fmt == "dot":
                self._send(HTTPStatus.OK, export_graphviz_dot(cur).encode("utf-8"), "text/vnd.graphviz; charset=utf-8",
                           extra={"Content-Disposition": 'attachment; filename="blastpath.dot"'})
                return
            if fmt == "md":
                self._send(HTTPStatus.OK, export_markdown_report(cur).encode("utf-8"), "text/markdown; charset=utf-8",
                           extra={"Content-Disposition": 'attachment; filename="blastpath-report.md"'})
                return
            if fmt == "csv":
                self._send(HTTPStatus.OK, export_remediation_csv(cur), "text/csv; charset=utf-8",
                           extra={"Content-Disposition": 'attachment; filename="blastpath-patches.csv"'})
                return
            if fmt == "sarif":
                self._send(HTTPStatus.OK, export_sarif(cur), "application/json; charset=utf-8",
                           extra={"Content-Disposition": 'attachment; filename="blastpath.sarif.json"'})
                return
            self._send(HTTPStatus.OK, json.dumps(cur, indent=2).encode("utf-8"), "application/json; charset=utf-8",
                       extra={"Content-Disposition": 'attachment; filename="blastpath-analysis.json"'})
            return

        target = _safe_static_path(parsed.path)
        if target is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        ext = os.path.splitext(target)[1].lower()
        ctype = MIME_EXTRA.get(ext) or mimetypes.guess_type(target)[0] or "application/octet-stream"
        with open(target, "rb") as fh:
            self._send(HTTPStatus.OK, fh.read(), ctype)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        st: BlastPathState = self.server.state  # type: ignore[attr-defined]
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/toggle-edge":
            eid = str(body.get("edge_id") or "")
            try:
                st.graph.toggle_edge(eid)
                self._json(HTTPStatus.OK, st.recompute(include_optimizer=True))
            except KeyError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/patch-node":
            nid = str(body.get("node_id") or "")
            try:
                state = bool(body.get("patched", True))
                st.graph.patch_node_edges(nid, state=state)
                self._json(HTTPStatus.OK, st.recompute(include_optimizer=True))
            except KeyError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if parsed.path == "/api/apply-optimal":
            budget = float(body.get("budget_hours") or st.budget_hours)
            st.budget_hours = max(2.0, min(60.0, budget))
            st.recompute(include_optimizer=True)
            pids = set((st.current.get("optimizer") or {}).get("patch_ids") or [])
            st.graph.set_patched(pids, True)
            res = st.recompute(include_optimizer=True)
            st.store.save(f"{st.graph.name} (optimal -{res['diff']['breach_drop_pct']}%)", st.current)
            res["snapshots"] = st.store.list_recent(10)
            self._json(HTTPStatus.OK, res)
            return

        if parsed.path == "/api/budget":
            st.budget_hours = max(2.0, min(60.0, float(body.get("budget_hours") or 16.0)))
            self._json(HTTPStatus.OK, st.recompute(include_optimizer=True))
            return

        if parsed.path == "/api/reset":
            for e in st.graph.edges.values():
                e.patched = False
            self._json(HTTPStatus.OK, st.recompute(include_optimizer=True))
            return

        if parsed.path == "/api/load-topology":
            tid = str(body.get("id") or "hybrid_corp")
            self._json(HTTPStatus.OK, st.load_graph(get_topology(tid)))
            return

        if parsed.path == "/api/import":
            try:
                g = AttackGraph.from_dict(body)
                self._json(HTTPStatus.OK, st.load_graph(g))
            except ValueError as exc:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})


def create_server(state: BlastPathState, host: str = "127.0.0.1", port: int = 8096) -> _BPServer:
    return _BPServer((host, int(port)), BlastPathHandler, state)
