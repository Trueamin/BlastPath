(function (global) {
  'use strict';

  function nodeColors(n) {
    if (n.is_entry) return { stroke: '#60a5fa', fill: '#0d1b2e', badge: 'ENTRY' };
    if (n.is_crown) return { stroke: '#ff3b5c', fill: '#2a0d17', badge: 'CROWN' };
    if (n.kind === 'identity' || n.kind === 'role') return { stroke: '#c084fc', fill: '#1d122d', badge: n.kind.toUpperCase() };
    if (n.kind === 'secret') return { stroke: '#ff8a3d', fill: '#26140c', badge: 'SECRET' };
    return { stroke: '#523e66', fill: '#150f1d', badge: n.zone.toUpperCase() };
  }

  function renderGraph(svgEl, analysis, selected, onSelectEdge, onSelectNode) {
    if (!svgEl || !analysis) return;
    const topo = analysis.topology;
    const nodes = topo.nodes || [];
    const edges = topo.edges || [];
    const nmap = {};
    nodes.forEach(n => { nmap[n.id] = n; });

    const topPathEdges = new Set((analysis.paths && analysis.paths[0] && analysis.paths[0].edges) || []);
    const minCutEdges = new Set(((analysis.min_cut && analysis.min_cut.cut_edges) || []).map(c => c.id));
    const heat = (analysis.monte_carlo && analysis.monte_carlo.node_heat) || {};

    let out =
      `<defs>` +
      `<marker id="arr-dim" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="#4b3a5c"/></marker>` +
      `<marker id="arr-cr" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="#ff3b5c"/></marker>` +
      `<marker id="arr-am" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="#ff8a3d"/></marker>` +
      `<marker id="arr-em" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="#34d399"/></marker>` +
      `</defs>`;

    // Subtle tier zone columns
    for (let t = 0; t <= 5; t++) {
      const tx = 65 + (865 * t) / 5;
      out += `<line x1="${tx.toFixed(1)}" y1="18" x2="${tx.toFixed(1)}" y2="500" stroke="#1b1424" stroke-dasharray="3 5"/>`;
    }

    // Draw edges first
    edges.forEach(e => {
      const a = nmap[e.src], b = nmap[e.dst];
      if (!a || !b) return;
      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.max(1, Math.hypot(dx, dy));
      const padS = 44, padE = 46;
      const x1 = a.x + (dx / dist) * padS;
      const y1 = a.y + (dy / dist) * (padS * 0.48);
      const x2 = b.x - (dx / dist) * padE;
      const y2 = b.y - (dy / dist) * (padE * 0.48);
      const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;

      const isSel = selected && selected.kind === 'edge' && selected.id === e.id;
      let stroke = '#4b3a5c', sw = 1.6, marker = 'url(#arr-dim)', cls = '', dash = '';
      if (e.patched) {
        stroke = '#34d399'; sw = 2.0; marker = 'url(#arr-em)'; dash = 'stroke-dasharray="5 5" opacity="0.65"';
      } else if (topPathEdges.has(e.id)) {
        stroke = '#ff3b5c'; sw = 3.2; marker = 'url(#arr-cr)'; cls = 'edge-active-top';
      } else if (minCutEdges.has(e.id)) {
        stroke = '#ff8a3d'; sw = 2.4; marker = 'url(#arr-am)';
      }
      if (isSel) sw += 1.4;

      out += `<g class="edge-hit" data-eid="${e.id}">`;
      out += `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="transparent" stroke-width="12"/>`;
      out += `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${stroke}" stroke-width="${sw}" ${dash} class="${cls}" marker-end="${marker}"/>`;
      if (topPathEdges.has(e.id) || minCutEdges.has(e.id) || e.patched || isSel) {
        const tag = e.patched ? 'CUT' : `${e.id} ${Math.round(e.prob * 100)}%`;
        out += `<rect x="${(mx - 24).toFixed(1)}" y="${(my - 8).toFixed(1)}" width="48" height="15" rx="2" fill="#070509" stroke="${stroke}" stroke-width="0.9"/>`;
        out += `<text x="${mx.toFixed(1)}" y="${(my + 3).toFixed(1)}" fill="${stroke}" font-size="8" font-weight="700" text-anchor="middle" font-family="monospace">${tag}</text>`;
      }
      out += `</g>`;
    });

    // Draw nodes
    nodes.forEach(n => {
      const col = nodeColors(n);
      const hp = heat[n.id] || 0;
      const isSel = selected && selected.kind === 'node' && selected.id === n.id;
      const rx = 46, ry = 22;
      const glow = (n.is_crown && hp > 10) ? `<rect x="${n.x - rx - 5}" y="${n.y - ry - 5}" width="${(rx + 5) * 2}" height="${(ry + 5) * 2}" fill="none" stroke="#ff3b5c" stroke-opacity="0.38" stroke-width="3"/>` : '';
      out += `<g class="node-grp" data-nid="${n.id}">`;
      out += glow;
      out += `<rect class="nb" x="${n.x - rx}" y="${n.y - ry}" width="${rx * 2}" height="${ry * 2}" rx="3" fill="${col.fill}" stroke="${isSel ? '#fff' : col.stroke}" stroke-width="${isSel ? 2.5 : (n.is_crown || n.is_entry ? 2.2 : 1.4)}"/>`;
      out += `<text x="${n.x}" y="${n.y - 4}" fill="#f3edf7" font-size="9" font-weight="700" text-anchor="middle" font-family="monospace">${n.label.slice(0, 14)}</text>`;
      out += `<text x="${n.x}" y="${n.y + 10}" fill="${hp >= 60 ? '#ff3b5c' : (hp >= 25 ? '#ff8a3d' : '#9887a8')}" font-size="7.8" text-anchor="middle" font-family="monospace">${col.badge} · ${hp.toFixed(0)}%</text>`;
      out += `</g>`;
    });

    svgEl.innerHTML = out;
    svgEl.querySelectorAll('.edge-hit').forEach(el => {
      el.addEventListener('click', ev => { ev.stopPropagation(); onSelectEdge(el.dataset.eid); });
    });
    svgEl.querySelectorAll('.node-grp').forEach(el => {
      el.addEventListener('click', ev => { ev.stopPropagation(); onSelectNode(el.dataset.nid); });
    });
  }

  global.BPGraph = { renderGraph };
})(window);
