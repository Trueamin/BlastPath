#!/usr/bin/env python3
"""BlastPath — Attack-Path Graph Engine, Yen K-Shortest Paths, Min-Cut & Monte Carlo Defense Optimizer."""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser

from blastpath import __version__
from blastpath.algorithms import analyze_graph, compute_diff
from blastpath.cli import format_report
from blastpath.exporters import (
    export_graphviz_dot,
    export_markdown_report,
    export_mermaid,
    export_remediation_csv,
    export_sarif,
)
from blastpath.graph import AttackGraph
from blastpath.server import BlastPathState, create_server
from blastpath.store import SnapshotStore
from blastpath.topologies import TOPOLOGY_BUILDERS, get_topology


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="blastpath",
        description="Attack-Path Graph Engine & Min-Cut Defense Optimizer by Trueamin.",
    )
    p.add_argument("--version", action="version", version=f"BlastPath {__version__}")
    p.add_argument("--topology", choices=list(TOPOLOGY_BUILDERS.keys()), default="hybrid_corp", help="Built-in lab topology")
    p.add_argument("--input", metavar="FILE", help="Load custom attack-graph JSON file")
    p.add_argument("--budget", type=float, default=16.0, help="Remediation hour budget for greedy optimizer (default: 16)")
    p.add_argument("--k-paths", type=int, default=8, help="Number of Yen K-shortest paths (default: 8)")
    p.add_argument("--runs", type=int, default=1200, help="Monte Carlo stochastic simulation runs (default: 1200)")
    p.add_argument("--patch", default="", help="Comma-separated edge IDs to patch before analysis (what-if)")
    p.add_argument("--auto-patch", action="store_true", help="Apply optimal budgeted remediation plan & show diff")
    p.add_argument("--demo", action="store_true", help="Run CLI analysis & optimal patch diff without launching server")
    p.add_argument("--db", default="blastpath.db", help="SQLite snapshot DB path")
    p.add_argument("--export-dot", metavar="FILE", help="Export Graphviz .dot graph")
    p.add_argument("--export-mmd", metavar="FILE", help="Export Mermaid .mmd flowchart")
    p.add_argument("--export-md", metavar="FILE", help="Export Markdown executive patch report")
    p.add_argument("--export-csv", metavar="FILE", help="Export remediation CSV ledger")
    p.add_argument("--export-sarif", metavar="FILE", help="Export SARIF 2.1.0 security findings JSON")
    p.add_argument("--export-json", metavar="FILE", help="Export full analysis JSON")
    p.add_argument("--host", default="127.0.0.1", help="Web war-room bind host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=8096, help="Web war-room port (default: 8096)")
    p.add_argument("--open", action="store_true", help="Open War-Room UI in default browser")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors in CLI output")
    return p.parse_args(argv)


def _save_exports(args: argparse.Namespace, analysis: dict) -> None:
    def wr(path, data: bytes, label: str):
        if path:
            with open(os.path.abspath(path), "wb") as fh:
                fh.write(data)
            print(f"Exported {label} -> {path} ({len(data):,} B)")
    wr(args.export_dot, export_graphviz_dot(analysis).encode("utf-8"), "Graphviz DOT")
    wr(args.export_mmd, export_mermaid(analysis).encode("utf-8"), "Mermaid diagram")
    wr(args.export_md, export_markdown_report(analysis).encode("utf-8"), "Markdown report")
    wr(args.export_csv, export_remediation_csv(analysis), "Remediation CSV")
    wr(args.export_sarif, export_sarif(analysis), "SARIF 2.1.0")
    wr(args.export_json, json.dumps(analysis, indent=2).encode("utf-8"), "Analysis JSON")


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.input:
        with open(os.path.abspath(args.input), "r", encoding="utf-8") as fh:
            g = AttackGraph.from_dict(json.load(fh))
    else:
        g = get_topology(args.topology)

    any_cli = args.demo or args.auto_patch or args.patch or any([
        args.export_dot, args.export_mmd, args.export_md, args.export_csv, args.export_sarif, args.export_json
    ])

    if any_cli:
        baseline = analyze_graph(g, k_paths=args.k_paths, sim_runs=args.runs, budget_hours=args.budget, include_optimizer=True)
        diff = None
        final_res = baseline
        if args.patch:
            pids = {x.strip() for x in args.patch.split(",") if x.strip()}
            g.set_patched(pids, True)
            final_res = analyze_graph(g, k_paths=args.k_paths, sim_runs=args.runs, budget_hours=args.budget, include_optimizer=True)
            diff = compute_diff(baseline, final_res)
        elif args.auto_patch and baseline.get("optimizer"):
            pids = set(baseline["optimizer"]["patch_ids"])
            g.set_patched(pids, True)
            final_res = analyze_graph(g, k_paths=args.k_paths, sim_runs=args.runs, budget_hours=args.budget, include_optimizer=True)
            # Preserve the executed patch plan inside exports when post-patch residual hits 0%
            if not (final_res.get("optimizer") or {}).get("patches"):
                final_res["optimizer"] = baseline["optimizer"]
            diff = compute_diff(baseline, final_res)
        print(format_report(final_res, diff=diff, use_color=not args.no_color))
        _save_exports(args, final_res)
        return 0

    store = SnapshotStore(args.db)
    state = BlastPathState(store, g, budget_hours=args.budget, k_paths=args.k_paths, sim_runs=args.runs)
    srv = create_server(state, host=args.host, port=args.port)
    url = f"http://{args.host}:{srv.server_address[1]}"
    print(f"BlastPath v{__version__} // Attack-Path War Room listening on {url}")
    print(f"Loaded topology: {g.name} ({len(g.nodes)} nodes, {len(g.edges)} edges)")
    print("Press Ctrl+C to stop.")
    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nBlastPath stopped.")
    finally:
        srv.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
