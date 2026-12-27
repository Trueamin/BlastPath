"""Crimson/Emerald ANSI War-Room CLI formatter for BlastPath."""

from __future__ import annotations

import sys
from typing import Any, Dict

RST = "\033[0m"
BLD = "\033[1m"
CRIM = "\033[38;2;255;59;92m"
EMR = "\033[38;2;52;211;153m"
AMB = "\033[38;2;255;138;61m"
BLU = "\033[38;2;96;165;250m"
DIM = "\033[38;2;148;163;184m"


def _p(color: bool):
    if not color or not sys.stdout.isatty():
        return "", "", "", "", "", "", ""
    return RST, BLD, CRIM, EMR, AMB, BLU, DIM


def format_report(analysis: Dict[str, Any], diff: Dict[str, Any] | None = None, use_color: bool = True) -> str:
    rst, bd, cr, em, am, bl, dm = _p(use_color)
    m = analysis["metrics"]
    topo = analysis["topology"]
    rc = cr if m["breach_pct"] >= 65 else (am if m["breach_pct"] >= 30 else em)
    lines = [
        f"{cr}{bd}BLASTPATH v1.0.0{rst} {dm}// Attack-Path & Min-Cut Defense Optimizer · Trueamin{rst}",
        f"{dm}{'─' * 72}{rst}",
        f"  Topology       : {bd}{topo['name']}{rst} ({m['node_count']} nodes, {m['active_edges']}/{m['edge_count']} active edges)",
        f"  Breach Risk    : {rc}{bd}{m['breach_pct']:.1f}% [{m['risk_level']}]{rst}  |  Avg Hops: {m['avg_hops']}  |  Max-Flow: {m['max_flow_capacity']}",
        f"  Min-Cut Size   : {bl}{m['min_cut_size']} bottleneck edges{rst}  |  Top K-Paths: {m['paths_found']} (best {m['top_path_pct']:.1f}%)",
    ]
    if diff and diff["patched_count"] > 0:
        lines.append(f"  {em}What-If Delta  : {diff['baseline_breach_pct']:.1f}% -> {diff['current_breach_pct']:.1f}%  (-{diff['breach_drop_pct']:.1f} pts, {diff['severed_paths']} paths severed, {diff['total_hours']}h){rst}")

    if analysis["paths"]:
        lines.append("")
        lines.append(f"  {bd}Yen's Top Attack Chains:{rst}")
        for p in analysis["paths"][:5]:
            chain = " -> ".join(p["nodes"])
            lines.append(f"    {cr}#{p['rank']}{rst} [{p['joint_pct']:4.1f}%] {chain}")

    opt = analysis.get("optimizer")
    if opt and opt.get("patches"):
        lines.append("")
        lines.append(f"  {bd}Optimal Remediation Plan ({opt['hours_used']}/{opt['budget_hours']}h budget):{rst}")
        lines.append(f"    {em}{opt['baseline_breach_pct']:.1f}% -> {opt['residual_breach_pct']:.1f}%  (Δ -{opt['absolute_drop_pct']:.1f}% / {opt['relative_reduction_pct']:.1f}% relative drop){rst}")
        for pt in opt["patches"]:
            lines.append(f"    {am}[{pt['step']}]{rst} {pt['edge_id']:<4} {pt['src']}->{pt['dst']} ({pt['patch_cost']}h)  {em}-{pt['drop_pct']:.1f}%{rst}  | {pt['remediation'][:46]}")
    return "\n".join(lines)
