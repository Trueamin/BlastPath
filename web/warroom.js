(function () {
  'use strict';

  let state = { payload: null, view: 'graph', selected: null };
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._tm);
    toast._tm = setTimeout(() => el.classList.remove('show'), 2500);
  }

  function switchView(name) {
    state.view = name;
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.view === name));
    document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-' + name));
    if (!state.payload) return;
    const a = state.payload.analysis;
    if (name === 'opt' && a.optimizer) window.BPCharts.drawWaterfall($('optWaterfall'), a.optimizer.waterfall);
    if (name === 'mc') {
      window.BPCharts.drawConvergence($('mcConvCanvas'), a.monte_carlo.convergence);
      window.BPCharts.drawHistogram($('mcHistCanvas'), a.monte_carlo.steps_histogram);
    }
    if (name === 'export') loadMermaidPreview();
  }

  async function postJson(url, body) {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    if (res.ok) {
      renderAll(await res.json());
      return true;
    }
    return false;
  }

  function selectEdge(eid) {
    state.selected = { kind: 'edge', id: eid };
    const a = state.payload.analysis;
    const e = a.topology.edges.find(x => x.id === eid);
    if (!e) return;
    $('inspType').textContent = `EDGE ${e.id}`;
    $('inspBox').innerHTML =
      `<div><b style="color:${e.patched ? '#34d399' : '#ff3b5c'};">${esc(e.src)} → ${esc(e.dst)}</b></div>` +
      `<div>VECTOR: ${esc(e.label)} (${esc(e.kind)})</div>` +
      `<div>PROB: ${Math.round(e.prob * 100)}% | COST: ${e.cost} | CAP: ${e.capacity}</div>` +
      `<div>EFFORT: ${e.patch_cost}h | MITRE: ${esc(e.mitre || '—')}</div>` +
      `<div style="margin-top:6px;color:#34d399;">FIX: ${esc(e.remediation)}</div>`;
    $('inspBtns').innerHTML = `<button class="btn ${e.patched ? 'crimson' : 'emerald'}" id="btnTogEdge" type="button" style="width:100%;">${e.patched ? 'REOPEN VECTOR' : 'PATCH / SEVER EDGE'}</button>`;
    $('btnTogEdge').onclick = async () => {
      if (await postJson('/api/toggle-edge', { edge_id: eid })) {
        const updated = state.payload.analysis.topology.edges.find(x => x.id === eid);
        toast(`${eid} -> ${(updated && updated.patched) ? 'PATCHED' : 'REOPENED'}`);
        selectEdge(eid);
      }
    };
    window.BPGraph.renderGraph($('attackSvg'), a, state.selected, selectEdge, selectNode);
  }

  function selectNode(nid) {
    state.selected = { kind: 'node', id: nid };
    const a = state.payload.analysis;
    const n = a.topology.nodes.find(x => x.id === nid);
    if (!n) return;
    const heat = (a.monte_carlo.node_heat || {})[nid] || 0;
    $('inspType').textContent = `NODE ${n.id}`;
    $('inspBox').innerHTML =
      `<div><b style="color:#60a5fa;">${esc(n.label)}</b></div>` +
      `<div>TYPE: ${esc(n.kind)} | ZONE: ${esc(n.zone)}</div>` +
      `<div>STACK: ${esc(n.os_or_tech || '—')}</div>` +
      `<div>VALUE: ${n.value}/100 | COMPROMISE: <b style="color:${heat >= 50 ? '#ff3b5c' : '#34d399'};">${heat.toFixed(1)}%</b></div>`;
    $('inspBtns').innerHTML = n.is_entry ? '' : `<button class="btn emerald" id="btnIsoNode" type="button" style="width:100%;">ISOLATE NODE (PATCH INCOMING)</button>`;
    if (!n.is_entry) {
      $('btnIsoNode').onclick = async () => {
        if (await postJson('/api/patch-node', { node_id: nid, patched: true })) toast(`Isolated node: ${n.label}`);
      };
    }
    window.BPGraph.renderGraph($('attackSvg'), a, state.selected, selectEdge, selectNode);
  }

  async function loadMermaidPreview() {
    const res = await fetch('/api/export?format=mmd');
    if (res.ok) $('mmdPreview').textContent = await res.text();
  }

  function renderAll(payload) {
    state.payload = payload;
    const a = payload.analysis;
    const m = a.metrics;
    const d = payload.diff;
    const opt = a.optimizer || {};

    $('topoBadge').textContent = a.topology.id;
    const rp = $('riskBadge');
    rp.textContent = `${m.risk_level} · ${m.breach_pct.toFixed(1)}%`;
    rp.className = 'risk-pill ' + m.risk_level;

    $('kBreach').textContent = `${m.breach_pct.toFixed(1)}%`;
    $('kRuns').textContent = `${a.monte_carlo.runs} trials`;
    $('kFlow').textContent = m.max_flow_capacity;
    $('kCut').textContent = `${m.min_cut_size} min-cut edges`;
    $('kPaths').textContent = m.paths_found;
    $('kBestPath').textContent = `best ${m.top_path_pct.toFixed(1)}%`;
    $('kHops').textContent = m.avg_hops.toFixed(2);
    $('kPatched').textContent = m.patched_edges;
    $('kActive').textContent = `${m.active_edges} active edges`;
    $('kRes').textContent = `${(opt.residual_breach_pct ?? m.breach_pct).toFixed(1)}%`;
    $('kHours').textContent = `${opt.hours_used || 0}/${payload.budget_hours}h`;
    $('graphSub').textContent = `${m.node_count} nodes · ${m.active_edges}/${m.edge_count} active edges`;

    window.BPGraph.renderGraph($('attackSvg'), a, state.selected, selectEdge, selectNode);

    // Crown jewel risk bars
    $('crownBars').innerHTML = Object.entries(a.monte_carlo.crown_risk || {}).map(([cid, pct]) => (
      `<div style="margin-bottom:8px;font-family:var(--mono);font-size:10px;">` +
      `<div style="display:flex;justify-content:space-between;margin-bottom:3px;"><span>${esc(cid)}</span><span style="color:${pct >= 50 ? '#ff3b5c' : '#34d399'};font-weight:700;">${pct}%</span></div>` +
      `<div style="height:7px;background:#070509;border:1px solid #2e2238;"><div style="height:100%;width:${pct}%;background:${pct >= 50 ? '#ff3b5c' : '#34d399'};"></div></div></div>`
    )).join('');

    // K-Shortest Paths table
    $('pathsSub').textContent = `${a.paths.length} chains`;
    $('pathsBody').innerHTML = a.paths.map(p => (
      `<tr><td>#${p.rank}</td><td style="color:#ff3b5c;font-weight:700;">${p.joint_pct.toFixed(1)}%</td><td>${p.cost}</td><td>${p.hops}</td>` +
      `<td>${esc(p.nodes.join(' → '))}</td><td style="color:#ff8a3d;">${esc(p.weakest_edge)}</td><td style="color:#c084fc;">${esc(p.mitre_chain.join(','))}</td>` +
      `<td><button class="btn sm emerald" data-pe="${esc(p.weakest_edge)}">CUT</button></td></tr>`
    )).join('');
    $('pathsBody').querySelectorAll('button[data-pe]').forEach(b => {
      b.onclick = () => postJson('/api/toggle-edge', { edge_id: b.dataset.pe }).then(() => toast(`Patched ${b.dataset.pe}`));
    });

    // Optimizer & Min-Cut
    $('budgetVal').textContent = `${payload.budget_hours}h`;
    $('budgetSlider').value = payload.budget_hours;
    $('optBody').innerHTML = (opt.patches || []).map(p => (
      `<tr><td>${p.step}</td><td style="color:#ff8a3d;">${esc(p.edge_id)}</td><td>${p.patch_cost}h</td>` +
      `<td style="color:#34d399;font-weight:700;">-${p.drop_pct}%</td><td>${p.roi_per_hour}</td><td>${esc(p.remediation.slice(0, 34))}</td></tr>`
    )).join('') || '<tr><td colspan="6" style="color:#34d399;">No remaining patches needed!</td></tr>';
    window.BPCharts.drawWaterfall($('optWaterfall'), opt.waterfall || []);

    $('cutSub').textContent = `max-flow capacity = ${a.min_cut.max_flow}`;
    $('cutBody').innerHTML = (a.min_cut.cut_edges || []).map(c => (
      `<tr><td style="color:#ff8a3d;font-weight:700;">${esc(c.id)}</td><td>${esc(c.src)}→${esc(c.dst)}</td><td>${c.capacity}</td><td>${c.patch_cost}h</td>` +
      `<td style="color:#c084fc;">${esc(c.mitre)}</td><td>${esc(c.remediation)}</td>` +
      `<td><button class="btn sm emerald" data-ce="${esc(c.id)}">PATCH</button></td></tr>`
    )).join('');
    $('cutBody').querySelectorAll('button[data-ce]').forEach(b => {
      b.onclick = () => postJson('/api/toggle-edge', { edge_id: b.dataset.ce }).then(() => toast(`Patched ${b.dataset.ce}`));
    });

    // Monte Carlo
    $('mcConvSub').textContent = `${a.monte_carlo.runs} stochastic runs`;
    window.BPCharts.drawConvergence($('mcConvCanvas'), a.monte_carlo.convergence);
    window.BPCharts.drawHistogram($('mcHistCanvas'), a.monte_carlo.steps_histogram);
    $('chokeBody').innerHTML = (a.choke_points || []).map(c => (
      `<tr><td style="color:#ff8a3d;font-weight:700;">${esc(c.id)}</td><td>${esc(c.src)}→${esc(c.dst)}</td><td>${Math.round(c.prob * 100)}%</td>` +
      `<td>${c.mc_heat_pct}%</td><td>${c.path_freq}</td><td>${c.in_min_cut ? '<span class="pill am">MIN-CUT</span>' : '—'}</td>` +
      `<td style="color:#ff3b5c;font-weight:700;">${c.choke_score}</td></tr>`
    )).join('');

    // Diff
    $('diffCards').innerHTML = [
      ['BASELINE RISK', `${d.baseline_breach_pct.toFixed(1)}%`, '#ff3b5c'],
      ['CURRENT RESIDUAL', `${d.current_breach_pct.toFixed(1)}%`, d.current_breach_pct < 15 ? '#34d399' : '#ff8a3d'],
      ['RELATIVE REDUCTION', `-${d.relative_reduction_pct.toFixed(1)}%`, '#34d399'],
      ['SEVERED PATHS / HRS', `${d.severed_paths} / ${d.total_hours}h`, '#60a5fa'],
    ].map(([l, v, c]) => `<div class="diff-card"><div class="kl">${l}</div><div class="kv" style="color:${c};">${v}</div></div>`).join('');
    $('diffSub').textContent = `${d.patched_count} patches active`;
    const patchedEdges = a.topology.edges.filter(e => e.patched);
    $('patchedBody').innerHTML = patchedEdges.map(e => (
      `<tr><td style="color:#34d399;font-weight:700;">${esc(e.id)}</td><td>${esc(e.src)}→${esc(e.dst)}</td><td style="color:#c084fc;">${esc(e.mitre)}</td>` +
      `<td>${e.patch_cost}h</td><td>${esc(e.remediation)}</td><td><button class="btn sm crimson" data-unp="${esc(e.id)}">REOPEN</button></td></tr>`
    )).join('') || '<tr><td colspan="6" style="color:#9887a8;">No patches applied yet.</td></tr>';
    $('patchedBody').querySelectorAll('button[data-unp]').forEach(b => {
      b.onclick = () => postJson('/api/toggle-edge', { edge_id: b.dataset.unp }).then(() => toast(`Reopened ${b.dataset.unp}`));
    });

    // Topologies
    $('topoGrid').innerHTML = (payload.topologies || []).map(t => (
      `<div class="topo-card ${t.id === a.topology.id ? 'active' : ''}">` +
      `<div><div style="font-family:var(--mono);font-size:12px;font-weight:800;color:#f3edf7;">${esc(t.name)}</div>` +
      `<div style="font-family:var(--mono);font-size:9.5px;color:#60a5fa;margin:3px 0;">${t.nodes} nodes · ${t.edges} edges</div>` +
      `<div style="font-size:11.5px;color:#9887a8;">${esc(t.description)}</div></div>` +
      `<button class="btn sm ${t.id === a.topology.id ? 'crimson' : ''}" data-topo="${esc(t.id)}">${t.id === a.topology.id ? 'ACTIVE' : 'LOAD TOPOLOGY'}</button></div>`
    )).join('');
    $('topoGrid').querySelectorAll('button[data-topo]').forEach(b => {
      b.onclick = () => postJson('/api/load-topology', { id: b.dataset.topo }).then(() => { state.selected = null; toast(`Loaded ${b.dataset.topo}`); switchView('graph'); });
    });

    if (state.view === 'export') loadMermaidPreview();
  }

  function init() {
    document.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => switchView(b.dataset.view)));
    const applyOpt = () => postJson('/api/apply-optimal', { budget_hours: Number($('budgetSlider').value || 16) }).then(() => toast('Applied optimal Min-Cut patch plan!'));
    $('autoPatchBtn').onclick = applyOpt;
    $('applyOptBtn2').onclick = applyOpt;
    $('resetBtn').onclick = () => postJson('/api/reset', {}).then(() => { state.selected = null; toast('All edges restored to baseline.'); });
    $('budgetSlider').addEventListener('change', e => postJson('/api/budget', { budget_hours: Number(e.target.value) }));
    $('importInput').addEventListener('change', async e => {
      const f = e.target.files[0];
      if (!f) return;
      try {
        const parsed = JSON.parse(await f.text());
        if (await postJson('/api/import', parsed)) toast(`Imported ${f.name}`);
      } catch { toast('Invalid topology JSON.'); }
      e.target.value = '';
    });
    document.addEventListener('keydown', e => {
      if (e.key === 'r' || e.key === 'R') $('resetBtn').click();
    });
    fetch('/api/state').then(r => r.json()).then(renderAll).catch(() => {});
  }

  document.addEventListener('DOMContentLoaded', init);
})();
