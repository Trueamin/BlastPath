"""Comprehensive unit and integration test suite for BlastPath (stdlib-only)."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from blastpath.algorithms import (
    analyze_graph,
    compute_diff,
    edmonds_karp_min_cut,
    monte_carlo_simulate,
    optimize_remediation,
    yen_k_shortest_paths,
)
from blastpath.exporters import (
    export_graphviz_dot,
    export_markdown_report,
    export_mermaid,
    export_remediation_csv,
    export_sarif,
)
from blastpath.graph import AttackGraph, Edge, Node
from blastpath.server import BlastPathState, create_server
from blastpath.store import SnapshotStore
from blastpath.topologies import get_topology


class TestGraphAlgorithms(unittest.TestCase):
    def test_dijkstra_yen_and_max_probability_equivalence(self):
        # Diamond graph: s -> a -> t (0.9 * 0.9 = 0.81), s -> b -> t (0.5 * 0.5 = 0.25)
        g = AttackGraph("diamond", "Diamond", "Test")
        for nid, en, cr in (("s", True, False), ("a", False, False), ("b", False, False), ("t", False, True)):
            g.add_node(Node(nid, nid, is_entry=en, is_crown=cr))
        g.add_edge(Edge("e1", "s", "a", prob=0.9, patch_cost=2.0))
        g.add_edge(Edge("e2", "a", "t", prob=0.9, patch_cost=2.0))
        g.add_edge(Edge("e3", "s", "b", prob=0.5, patch_cost=2.0))
        g.add_edge(Edge("e4", "b", "t", prob=0.5, patch_cost=2.0))

        paths = yen_k_shortest_paths(g, k=4)
        self.assertEqual(len(paths), 2)
        self.assertEqual(paths[0]["nodes"], ["s", "a", "t"])
        self.assertAlmostEqual(paths[0]["joint_prob"], 0.81, places=3)
        self.assertAlmostEqual(paths[0]["cost"], -math.log(0.81), places=3)
        self.assertEqual(paths[1]["nodes"], ["s", "b", "t"])
        self.assertAlmostEqual(paths[1]["joint_prob"], 0.25, places=3)

        # Edmonds-Karp min-cut: max_flow = 90 + 50 = 140
        mc_cut = edmonds_karp_min_cut(g)
        self.assertEqual(mc_cut["max_flow"], 140)
        self.assertEqual(mc_cut["cut_size"], 2)

        # Patching e1 + e3 completely severs crown reachability
        g.set_patched({"e1", "e3"}, True)
        self.assertEqual(yen_k_shortest_paths(g, k=4), [])
        self.assertEqual(edmonds_karp_min_cut(g)["max_flow"], 0)
        self.assertEqual(monte_carlo_simulate(g, runs=200, seed=1)["breach_pct"], 0.0)

    def test_hybrid_corp_optimizer_and_diff(self):
        g = get_topology("hybrid_corp")
        base = analyze_graph(g, k_paths=8, sim_runs=800, budget_hours=16.0, include_optimizer=True, seed=2026)
        self.assertEqual(base["metrics"]["node_count"], 17)
        self.assertEqual(base["metrics"]["edge_count"], 26)
        self.assertGreater(base["metrics"]["breach_pct"], 75.0)
        self.assertEqual(base["min_cut"]["cut_size"], 3)

        opt = base["optimizer"]
        self.assertLessEqual(opt["hours_used"], 16.0)
        self.assertLess(opt["residual_breach_pct"], 10.0)

        g.set_patched(set(opt["patch_ids"]), True)
        after = analyze_graph(g, k_paths=8, sim_runs=800, budget_hours=16.0, include_optimizer=False, seed=2026)
        diff = compute_diff(base, after)
        self.assertGreater(diff["breach_drop_pct"], 70.0)
        self.assertGreater(diff["severed_paths"], 0)

    def test_all_three_topologies_and_exports(self):
        for tid in ("hybrid_corp", "saas_k8s", "ot_convergence"):
            g = get_topology(tid)
            res = analyze_graph(g, k_paths=6, sim_runs=300, budget_hours=12.0, include_optimizer=True)
            self.assertGreater(res["metrics"]["paths_found"], 0)
            self.assertIn("flowchart LR", export_mermaid(res))
            self.assertIn("digraph BlastPath", export_graphviz_dot(res))
            self.assertIn("Optimal Patch Plan", export_markdown_report(res))
            self.assertIn(b"edge_id", export_remediation_csv(res))
            sarif = json.loads(export_sarif(res).decode("utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreater(len(sarif["runs"][0]["results"]), 0)

    def test_topology_validation_rejects_invalid(self):
        with self.assertRaises(ValueError):
            AttackGraph.from_dict({"nodes": [{"id": "a"}], "edges": []})
        with self.assertRaises(ValueError):
            AttackGraph.from_dict({"nodes": [{"id": "a"}, {"id": "b"}], "edges": [{"src": "a", "dst": "b"}]})


class TestCLIAndHTTPServer(unittest.TestCase):
    def test_cli_demo_autopatch_and_exports(self):
        script = os.path.join(ROOT_DIR, "blastpath.py")
        with tempfile.TemporaryDirectory() as tmpd:
            dot_p = os.path.join(tmpd, "g.dot")
            mmd_p = os.path.join(tmpd, "g.mmd")
            sarif_p = os.path.join(tmpd, "g.sarif.json")
            r = subprocess.run(
                [sys.executable, script, "--topology", "saas_k8s", "--auto-patch", "--runs", "300",
                 "--export-dot", dot_p, "--export-mmd", mmd_p, "--export-sarif", sarif_p, "--no-color"],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("BLASTPATH", r.stdout)
            self.assertIn("What-If Delta", r.stdout)
            self.assertNotIn("\033[", r.stdout)
            with open(dot_p, encoding="utf-8") as fh:
                self.assertIn("PATCHED", fh.read())
            with open(mmd_p, encoding="utf-8") as fh:
                self.assertIn("flowchart LR", fh.read())
            with open(sarif_p, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read())["version"], "2.1.0")

    def test_http_api_patch_lifecycle_and_security(self):
        store = SnapshotStore(":memory:")
        g = get_topology("ot_convergence")
        st = BlastPathState(store, g, budget_hours=12.0, k_paths=6, sim_runs=300)
        srv = create_server(st, host="127.0.0.1", port=0)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            def req(path, method="GET", body=None):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                hdrs = {"Content-Type": "application/json"} if data is not None else {}
                rq = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
                try:
                    with urllib.request.urlopen(rq, timeout=5) as resp:
                        return resp.status, dict(resp.headers), resp.read()
                except urllib.error.HTTPError as exc:
                    return exc.code, dict(exc.headers), exc.read()

            c, hdrs, _ = req("/api/health")
            self.assertEqual(c, 200)
            self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
            self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))

            c_t, _, raw_t = req("/api/toggle-edge", "POST", {"edge_id": "o01"})
            self.assertEqual(c_t, 200)
            self.assertEqual(json.loads(raw_t)["diff"]["patched_count"], 1)

            c_opt, _, raw_opt = req("/api/apply-optimal", "POST", {"budget_hours": 10})
            self.assertEqual(c_opt, 200)
            self.assertEqual(json.loads(raw_opt)["analysis"]["metrics"]["breach_pct"], 0.0)

            c_rst, _, raw_rst = req("/api/reset", "POST", {})
            self.assertEqual(c_rst, 200)
            self.assertEqual(json.loads(raw_rst)["diff"]["patched_count"], 0)

            c_idx, _, raw_idx = req("/")
            self.assertEqual(c_idx, 200)
            self.assertIn(b"TRUEAMIN", raw_idx)

            for bad in ("/../blastpath.py", "/%2e%2e/blastpath.py"):
                self.assertEqual(req(bad)[0], 404)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()


if __name__ == "__main__":
    unittest.main()
