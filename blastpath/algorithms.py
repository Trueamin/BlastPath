"""Pure-Python purple-team graph algorithms for BlastPath.

Implements:
  - Dijkstra shortest additive-cost (-ln(p)) / max-probability breach path
  - Yen's K-Shortest Loopless Paths across all entry->crown pairs
  - Edmonds-Karp Max-Flow / Minimum s-t Cut (exact bottleneck edges)
  - Monte Carlo Stochastic Breach Simulation (probabilistic risk, steps histogram & node heatmap)
  - Budgeted Greedy Submodular Remediation Optimizer (maximizing ΔBreachProb / patch_hours)
  - Baseline vs Patched What-If Diff Analyzer
"""

from __future__ import annotations

import heapq
import math
import random
from collections import Counter, deque
from typing import Any, Dict, List, Optional, Set, Tuple

from .graph import AttackGraph, Edge

SUPER_SRC = "__SUPER_SRC__"
SUPER_DST = "__SUPER_DST__"


def _dijkstra(
    g: AttackGraph,
    src: str,
    dst: str,
    banned_nodes: Optional[Set[str]] = None,
    banned_edges: Optional[Set[str]] = None,
) -> Optional[Tuple[float, List[str], List[str]]]:
    """Return (total_cost, node_seq, edge_seq) maximizing joint probability prod(p)."""
    b_nodes = banned_nodes or set()
    b_edges = banned_edges or set()
    if src in b_nodes or dst in b_nodes:
        return None
    dist: Dict[str, float] = {src: 0.0}
    prev: Dict[str, Tuple[str, str]] = {}
    pq: List[Tuple[float, str]] = [(0.0, src)]

    while pq:
        d, u = heapq.heappop(pq)
        if d > dist.get(u, float("inf")) + 1e-12:
            continue
        if u == dst:
            nodes = [dst]
            edges = []
            cur = dst
            while cur != src:
                pu, eid = prev[cur]
                nodes.append(pu)
                edges.append(eid)
                cur = pu
            nodes.reverse()
            edges.reverse()
            return d, nodes, edges
        for e in g.outgoing(u, include_patched=False):
            if e.id in b_edges or e.dst in b_nodes:
                continue
            nd = d + e.cost
            if nd + 1e-12 < dist.get(e.dst, float("inf")):
                dist[e.dst] = nd
                prev[e.dst] = (u, e.id)
                heapq.heappush(pq, (nd, e.dst))
    return None


def _path_prob(g: AttackGraph, edge_ids: List[str]) -> float:
    p = 1.0
    for eid in edge_ids:
        p *= g.edges[eid].prob
    return p


def _path_cost(g: AttackGraph, edge_ids: List[str]) -> float:
    return sum(g.edges[eid].cost for eid in edge_ids)


def yen_k_shortest_paths(g: AttackGraph, k: int = 8) -> List[Dict[str, Any]]:
    """Compute top-K distinct loopless attack paths across all (entry, crown) pairs using Yen's algorithm."""
    entries = g.entries()
    crowns = g.crowns()
    if not entries or not crowns:
        return []

    found_keys: Set[Tuple[str, ...]] = set()
    candidates: List[Tuple[float, List[str], List[str]]] = []
    accepted: List[Tuple[float, List[str], List[str]]] = []

    # Seed initial shortest path for every (entry, crown) pair
    for s in entries:
        for t in crowns:
            res = _dijkstra(g, s, t)
            if res is not None:
                c, ns, es = res
                ek = tuple(es)
                if ek not in found_keys:
                    found_keys.add(ek)
                    heapq.heappush(candidates, (c, ns, es))

    while candidates and len(accepted) < k:
        best_cost, best_nodes, best_edges = heapq.heappop(candidates)
        accepted.append((best_cost, best_nodes, best_edges))
        if len(accepted) >= k:
            break

        # Spur deviations along each node index i of the latest accepted path
        for i in range(len(best_edges)):
            spur_node = best_nodes[i]
            root_nodes = best_nodes[:i + 1]
            root_edges = best_edges[:i]
            root_cost = _path_cost(g, root_edges)

            banned_nodes: Set[str] = set(root_nodes[:-1])
            banned_edges: Set[str] = set()
            for _, p_nodes, p_edges in accepted:
                if len(p_edges) > i and p_nodes[:i + 1] == root_nodes:
                    banned_edges.add(p_edges[i])

            target_crown = best_nodes[-1]
            spur_res = _dijkstra(g, spur_node, target_crown, banned_nodes=banned_nodes, banned_edges=banned_edges)
            if spur_res is None:
                continue
            s_cost, s_nodes, s_edges = spur_res
            total_nodes = root_nodes[:-1] + s_nodes
            total_edges = root_edges + s_edges
            ek = tuple(total_edges)
            if ek not in found_keys:
                found_keys.add(ek)
                heapq.heappush(candidates, (root_cost + s_cost, total_nodes, total_edges))

    out: List[Dict[str, Any]] = []
    for idx, (cost, nodes, edges) in enumerate(accepted, 1):
        prob = _path_prob(g, edges)
        weakest_eid = min(edges, key=lambda eid: g.edges[eid].prob) if edges else ""
        mitres = [g.edges[eid].mitre for eid in edges if g.edges[eid].mitre]
        out.append({
            "rank": idx,
            "nodes": nodes,
            "edges": edges,
            "hops": len(edges),
            "cost": round(cost, 4),
            "joint_prob": round(prob, 4),
            "joint_pct": round(prob * 100.0, 1),
            "entry": nodes[0],
            "crown": nodes[-1],
            "crown_label": g.nodes[nodes[-1]].label,
            "crown_value": g.nodes[nodes[-1]].value,
            "weakest_edge": weakest_eid,
            "mitre_chain": mitres,
        })
    return out


def edmonds_karp_min_cut(g: AttackGraph) -> Dict[str, Any]:
    """Compute exact minimum s-t cut capacity & bottleneck edge IDs separating entries from crowns."""
    entries = g.entries()
    crowns = g.crowns()
    if not entries or not crowns:
        return {"max_flow": 0, "cut_edges": [], "reachable_side": []}

    INF = 10 ** 9
    # Build residual graph keyed by (u, v) using unique virtual edges mapped back to real edge IDs
    cap: Dict[str, Dict[str, int]] = {}
    real_map: Dict[Tuple[str, str], List[Edge]] = {}

    def add_cap(u: str, v: str, c: int) -> None:
        cap.setdefault(u, {})
        cap.setdefault(v, {})
        cap[u][v] = cap[u].get(v, 0) + c
        cap[v].setdefault(u, 0)

    for s in entries:
        add_cap(SUPER_SRC, s, INF)
    for t in crowns:
        add_cap(t, SUPER_DST, INF)
    for e in g.edges.values():
        if e.patched:
            continue
        add_cap(e.src, e.dst, e.capacity)
        real_map.setdefault((e.src, e.dst), []).append(e)

    max_flow = 0
    while True:
        parent: Dict[str, str] = {SUPER_SRC: ""}
        q = deque([SUPER_SRC])
        while q and SUPER_DST not in parent:
            u = q.popleft()
            for v, c in cap.get(u, {}).items():
                if v not in parent and c > 0:
                    parent[v] = u
                    q.append(v)
        if SUPER_DST not in parent:
            break
        # Find bottleneck flow
        push = INF
        v = SUPER_DST
        while v != SUPER_SRC:
            u = parent[v]
            push = min(push, cap[u][v])
            v = u
        # Augment residual capacities
        v = SUPER_DST
        while v != SUPER_SRC:
            u = parent[v]
            cap[u][v] -= push
            cap[v][u] = cap[v].get(u, 0) + push
            v = u
        max_flow += push

    # BFS on residual graph to extract the S-side of the minimum cut
    visited: Set[str] = {SUPER_SRC}
    q = deque([SUPER_SRC])
    while q:
        u = q.popleft()
        for v, c in cap.get(u, {}).items():
            if v not in visited and c > 0:
                visited.add(v)
                q.append(v)

    cut_edges: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    for (u, v), elist in real_map.items():
        if u in visited and v not in visited:
            for e in elist:
                if e.id not in seen_ids:
                    seen_ids.add(e.id)
                    cut_edges.append({
                        "id": e.id,
                        "src": e.src,
                        "dst": e.dst,
                        "label": e.label,
                        "prob": round(e.prob, 3),
                        "capacity": e.capacity,
                        "patch_cost": e.patch_cost,
                        "mitre": e.mitre,
                        "remediation": e.remediation,
                    })
    cut_edges.sort(key=lambda x: x["capacity"], reverse=True)
    real_s = sorted(n for n in visited if n not in (SUPER_SRC, SUPER_DST) and n in g.nodes)
    return {
        "max_flow": max_flow,
        "cut_size": len(cut_edges),
        "total_patch_hours": round(sum(x["patch_cost"] for x in cut_edges), 1),
        "cut_edges": cut_edges,
        "reachable_side": real_s,
    }


def monte_carlo_simulate(g: AttackGraph, runs: int = 1200, seed: int = 2026) -> Dict[str, Any]:
    """Run N stochastic breach campaigns where each unpatched edge succeeds with probability p."""
    rng = random.Random(seed)
    entries = g.entries()
    crowns = set(g.crowns())
    adj: Dict[str, List[Edge]] = {nid: g.outgoing(nid, include_patched=False) for nid in g.nodes}

    n_runs = max(100, min(10000, int(runs)))
    breaches = 0
    crown_hits: Counter[str] = Counter()
    node_hits: Counter[str] = Counter()
    edge_hits: Counter[str] = Counter()
    steps_dist: Counter[int] = Counter()
    convergence: List[Dict[str, Any]] = []
    checkpoints = {max(1, int(n_runs * i / 20)) for i in range(1, 21)}

    for r in range(1, n_runs + 1):
        reached: Dict[str, int] = {e: 0 for e in entries}
        frontier = list(entries)
        for e in entries:
            node_hits[e] += 1
        crown_step: Optional[int] = None
        hit_any = False

        # BFS-like stochastic campaign wave
        idx = 0
        while idx < len(frontier):
            u = frontier[idx]
            idx += 1
            du = reached[u]
            if du >= 12:
                continue
            for ed in adj.get(u, []):
                if ed.dst in reached:
                    continue
                if rng.random() <= ed.prob:
                    reached[ed.dst] = du + 1
                    node_hits[ed.dst] += 1
                    edge_hits[ed.id] += 1
                    frontier.append(ed.dst)
                    if ed.dst in crowns:
                        crown_hits[ed.dst] += 1
                        hit_any = True
                        if crown_step is None or (du + 1) < crown_step:
                            crown_step = du + 1
        if hit_any:
            breaches += 1
            if crown_step is not None:
                steps_dist[crown_step] += 1
        if r in checkpoints:
            convergence.append({"run": r, "breach_pct": round((breaches * 100.0) / r, 2)})

    breach_prob = round((breaches * 100.0) / n_runs, 2)
    avg_steps = round(sum(s * c for s, c in steps_dist.items()) / max(1, breaches), 2) if breaches else 0.0
    hist = [
        {"hops": h, "count": steps_dist[h], "pct": round((steps_dist[h] * 100.0) / n_runs, 2)}
        for h in sorted(steps_dist.keys())
    ]
    node_heat = {nid: round((node_hits[nid] * 100.0) / n_runs, 1) for nid in g.nodes}
    edge_heat = {eid: round((edge_hits[eid] * 100.0) / n_runs, 1) for eid in g.edges}
    crown_risk = {cid: round((crown_hits[cid] * 100.0) / n_runs, 1) for cid in sorted(crowns)}

    return {
        "runs": n_runs,
        "breaches": breaches,
        "breach_pct": breach_prob,
        "avg_hops": avg_steps,
        "convergence": convergence,
        "steps_histogram": hist,
        "node_heat": node_heat,
        "edge_heat": edge_heat,
        "crown_risk": crown_risk,
    }


def optimize_remediation(
    g: AttackGraph,
    budget_hours: float = 16.0,
    max_patches: int = 5,
    sim_runs: int = 500,
    seed: int = 2026,
) -> Dict[str, Any]:
    """Greedy budgeted patch optimizer maximizing marginal breach-probability reduction per hour."""
    work = g.clone()
    base_mc = monte_carlo_simulate(work, runs=sim_runs, seed=seed)
    base_pct = base_mc["breach_pct"]
    cur_pct = base_pct
    remaining_budget = max(1.0, float(budget_hours))
    selected: List[Dict[str, Any]] = []
    waterfall: List[Dict[str, Any]] = [{"step": 0, "label": "Baseline", "breach_pct": base_pct, "hours_used": 0.0}]
    hours_used = 0.0

    for step in range(1, max(1, int(max_patches)) + 1):
        if cur_pct <= 0.1:
            break
        # Pre-filter candidate edges: active edges traversed in MC simulation or in K-shortest paths
        top_paths = yen_k_shortest_paths(work, k=10)
        if not top_paths:
            break
        cand_ids: Set[str] = set()
        for p in top_paths:
            cand_ids.update(p["edges"])
        # Filter affordable unpatched candidates
        cands = [
            work.edges[eid] for eid in sorted(cand_ids)
            if not work.edges[eid].patched and work.edges[eid].patch_cost <= remaining_budget + 1e-6
        ]
        if not cands:
            break

        best_edge: Optional[Edge] = None
        best_roi = -1.0
        best_after_pct = cur_pct
        best_drop = 0.0

        # Also score by fast edge-hit heuristic if many candidates exist
        cur_mc = monte_carlo_simulate(work, runs=max(250, sim_runs // 2), seed=seed + step)
        cands.sort(key=lambda e: cur_mc["edge_heat"].get(e.id, 0.0) / e.patch_cost, reverse=True)

        for e in cands[:12]:
            e.patched = True
            trial_mc = monte_carlo_simulate(work, runs=sim_runs, seed=seed)
            e.patched = False
            drop = max(0.0, cur_pct - trial_mc["breach_pct"])
            # Break ties toward edges that also shrink max-flow capacity
            roi = (drop / e.patch_cost) + (0.001 * e.capacity / e.patch_cost if drop > 0 else 0.0)
            if roi > best_roi:
                best_roi = roi
                best_edge = e
                best_after_pct = trial_mc["breach_pct"]
                best_drop = drop

        if best_edge is None or best_drop < 0.1:
            # Fallback to exact min-cut edge if budget allows
            mc_cut = edmonds_karp_min_cut(work)
            aff = [ce for ce in mc_cut["cut_edges"] if ce["patch_cost"] <= remaining_budget + 1e-6]
            if not aff:
                break
            best_edge = work.edges[aff[0]["id"]]
            best_edge.patched = True
            t_mc = monte_carlo_simulate(work, runs=sim_runs, seed=seed)
            best_after_pct = t_mc["breach_pct"]
            best_drop = max(0.0, cur_pct - best_after_pct)
        else:
            best_edge.patched = True

        hours_used = round(hours_used + best_edge.patch_cost, 1)
        remaining_budget = round(remaining_budget - best_edge.patch_cost, 1)
        selected.append({
            "step": step,
            "edge_id": best_edge.id,
            "src": best_edge.src,
            "dst": best_edge.dst,
            "label": best_edge.label,
            "mitre": best_edge.mitre,
            "patch_cost": best_edge.patch_cost,
            "before_pct": round(cur_pct, 2),
            "after_pct": round(best_after_pct, 2),
            "drop_pct": round(best_drop, 2),
            "roi_per_hour": round(best_drop / best_edge.patch_cost, 2),
            "remediation": best_edge.remediation,
        })
        cur_pct = best_after_pct
        waterfall.append({
            "step": step,
            "label": f"Patch {best_edge.id}",
            "breach_pct": round(cur_pct, 2),
            "hours_used": hours_used,
        })

    reduction = round(base_pct - cur_pct, 2)
    rel_pct = round((reduction * 100.0 / base_pct), 1) if base_pct > 0 else 0.0
    return {
        "budget_hours": budget_hours,
        "hours_used": hours_used,
        "baseline_breach_pct": base_pct,
        "residual_breach_pct": round(cur_pct, 2),
        "absolute_drop_pct": reduction,
        "relative_reduction_pct": rel_pct,
        "patches": selected,
        "patch_ids": [p["edge_id"] for p in selected],
        "waterfall": waterfall,
    }


def analyze_graph(
    g: AttackGraph,
    k_paths: int = 8,
    sim_runs: int = 1200,
    budget_hours: float = 16.0,
    include_optimizer: bool = True,
    seed: int = 2026,
) -> Dict[str, Any]:
    """Run complete BlastPath analytical pipeline over an AttackGraph snapshot."""
    paths = yen_k_shortest_paths(g, k=k_paths)
    min_cut = edmonds_karp_min_cut(g)
    mc = monte_carlo_simulate(g, runs=sim_runs, seed=seed)

    # Choke-point centrality ranking across top-K paths + Monte Carlo edge heat
    path_freq: Counter[str] = Counter()
    for p in paths:
        for eid in p["edges"]:
            path_freq[eid] += 1
    choke_edges = []
    cut_ids = {ce["id"] for ce in min_cut["cut_edges"]}
    for eid, e in g.edges.items():
        if e.patched:
            continue
        freq = path_freq.get(eid, 0)
        heat = mc["edge_heat"].get(eid, 0.0)
        score = round(min(100.0, heat * 0.65 + (freq / max(1, len(paths))) * 35.0 + (12.0 if eid in cut_ids else 0.0)), 1)
        if freq > 0 or heat >= 5.0 or eid in cut_ids:
            choke_edges.append({
                "id": eid,
                "src": e.src,
                "dst": e.dst,
                "label": e.label,
                "prob": e.prob,
                "patch_cost": e.patch_cost,
                "path_freq": freq,
                "mc_heat_pct": heat,
                "in_min_cut": eid in cut_ids,
                "choke_score": score,
                "mitre": e.mitre,
                "remediation": e.remediation,
            })
    choke_edges.sort(key=lambda x: x["choke_score"], reverse=True)

    opt = optimize_remediation(g, budget_hours=budget_hours, max_patches=5, sim_runs=min(600, sim_runs), seed=seed) if include_optimizer else None

    active_edge_count = sum(1 for e in g.edges.values() if not e.patched)
    return {
        "topology": g.to_dict(),
        "metrics": {
            "node_count": len(g.nodes),
            "edge_count": len(g.edges),
            "active_edges": active_edge_count,
            "patched_edges": len(g.edges) - active_edge_count,
            "paths_found": len(paths),
            "top_path_pct": paths[0]["joint_pct"] if paths else 0.0,
            "breach_pct": mc["breach_pct"],
            "avg_hops": mc["avg_hops"],
            "max_flow_capacity": min_cut["max_flow"],
            "min_cut_size": min_cut["cut_size"],
            "risk_level": "CRITICAL" if mc["breach_pct"] >= 65 else ("HIGH" if mc["breach_pct"] >= 35 else ("MEDIUM" if mc["breach_pct"] >= 10 else "SECURED")),
        },
        "paths": paths,
        "min_cut": min_cut,
        "choke_points": choke_edges[:10],
        "monte_carlo": mc,
        "optimizer": opt,
    }


def compute_diff(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Compare baseline vs current patched graph analysis for What-If Delta panel."""
    b_m = baseline["metrics"]
    c_m = current["metrics"]
    b_pids = {tuple(p["edges"]) for p in baseline["paths"]}
    c_pids = {tuple(p["edges"]) for p in current["paths"]}
    severed = len(b_pids - c_pids)
    prob_drop = round(b_m["breach_pct"] - c_m["breach_pct"], 2)
    rel_drop = round((prob_drop * 100.0 / b_m["breach_pct"]), 1) if b_m["breach_pct"] > 0 else 0.0
    patched_ids = current["topology"]["patched_edges"]
    hours = round(sum(e["patch_cost"] for e in current["topology"]["edges"] if e["patched"]), 1)
    return {
        "baseline_breach_pct": b_m["breach_pct"],
        "current_breach_pct": c_m["breach_pct"],
        "breach_drop_pct": prob_drop,
        "relative_reduction_pct": rel_drop,
        "baseline_max_flow": b_m["max_flow_capacity"],
        "current_max_flow": c_m["max_flow_capacity"],
        "baseline_paths": b_m["paths_found"],
        "current_paths": c_m["paths_found"],
        "severed_paths": severed,
        "patched_count": len(patched_ids),
        "patched_ids": patched_ids,
        "total_hours": hours,
        "roi_per_hour": round(prob_drop / max(0.5, hours), 2) if hours > 0 else 0.0,
    }
