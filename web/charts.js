(function (global) {
  'use strict';

  function drawWaterfall(cv, waterfall) {
    if (!cv) return;
    const ctx = cv.getContext('2d');
    const W = cv.width, H = cv.height;
    ctx.fillStyle = '#070509';
    ctx.fillRect(0, 0, W, H);
    const items = waterfall || [];
    if (!items.length) return;
    const padL = 46, padR = 20, padT = 26, padB = 38;
    const pw = W - padL - padR, ph = H - padT - padB;
    const step = pw / items.length;
    const bw = Math.min(64, step * 0.56);

    ctx.strokeStyle = '#1f1629';
    for (let g = 0; g <= 4; g++) {
      const y = padT + (ph * g) / 4;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke();
      ctx.fillStyle = '#9887a8'; ctx.font = '9.5px monospace'; ctx.textAlign = 'right';
      ctx.fillText(`${100 - g * 25}%`, padL - 7, y + 3);
    }

    items.forEach((it, i) => {
      const cx = padL + step * (i + 0.5);
      const bh = (Math.max(0, Math.min(100, it.breach_pct)) / 100) * ph;
      const y = padT + ph - bh;
      const col = i === 0 ? '#ff3b5c' : (it.breach_pct <= 5 ? '#34d399' : '#ff8a3d');
      ctx.fillStyle = col + '44';
      ctx.fillRect(cx - bw / 2, y, bw, bh);
      ctx.strokeStyle = col;
      ctx.lineWidth = 2;
      ctx.strokeRect(cx - bw / 2, y, bw, bh);
      ctx.fillStyle = '#f3edf7'; ctx.font = '10px monospace'; ctx.textAlign = 'center';
      ctx.fillText(`${it.breach_pct.toFixed(1)}%`, cx, Math.max(14, y - 5));
      ctx.fillStyle = '#9887a8'; ctx.font = '9px monospace';
      ctx.fillText(it.label.replace('Patch ', ''), cx, H - 14);
    });
  }

  function drawConvergence(cv, series) {
    if (!cv) return;
    const ctx = cv.getContext('2d');
    const W = cv.width, H = cv.height;
    ctx.fillStyle = '#070509';
    ctx.fillRect(0, 0, W, H);
    if (!series || series.length < 2) return;
    const padL = 46, padR = 20, padT = 22, padB = 34;
    const pw = W - padL - padR, ph = H - padT - padB;
    ctx.strokeStyle = '#1f1629';
    for (let g = 0; g <= 4; g++) {
      const y = padT + (ph * g) / 4;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke();
      ctx.fillStyle = '#9887a8'; ctx.font = '9.5px monospace'; ctx.textAlign = 'right';
      ctx.fillText(`${100 - g * 25}%`, padL - 7, y + 3);
    }
    ctx.strokeStyle = '#ff3b5c'; ctx.lineWidth = 2.2;
    ctx.beginPath();
    series.forEach((p, i) => {
      const x = padL + (i / (series.length - 1)) * pw;
      const y = padT + ph - (p.breach_pct / 100) * ph;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.fillStyle = '#e2d4f0'; ctx.font = '10px monospace'; ctx.textAlign = 'left';
    const last = series[series.length - 1];
    ctx.fillText(`FINAL CONVERGENCE: ${last.breach_pct.toFixed(1)}% (${last.run} runs)`, padL + 8, 15);
  }

  function drawHistogram(cv, hist) {
    if (!cv) return;
    const ctx = cv.getContext('2d');
    const W = cv.width, H = cv.height;
    ctx.fillStyle = '#070509';
    ctx.fillRect(0, 0, W, H);
    if (!hist || !hist.length) {
      ctx.fillStyle = '#34d399'; ctx.font = '12px monospace'; ctx.textAlign = 'center';
      ctx.fillText('ZERO BREACHES OBSERVED — CROWN JEWELS ISOLATED', W / 2, H / 2);
      return;
    }
    const maxC = Math.max(1, ...hist.map(h => h.count));
    const padL = 44, padR = 20, padT = 24, padB = 34;
    const pw = W - padL - padR, ph = H - padT - padB;
    const step = pw / hist.length;
    const bw = Math.min(54, step * 0.58);
    hist.forEach((it, i) => {
      const cx = padL + step * (i + 0.5);
      const bh = (it.count / maxC) * ph;
      const y = padT + ph - bh;
      ctx.fillStyle = 'rgba(255, 138, 61, 0.35)';
      ctx.fillRect(cx - bw / 2, y, bw, bh);
      ctx.strokeStyle = '#ff8a3d'; ctx.lineWidth = 2;
      ctx.strokeRect(cx - bw / 2, y, bw, bh);
      ctx.fillStyle = '#f3edf7'; ctx.font = '9.5px monospace'; ctx.textAlign = 'center';
      ctx.fillText(`${it.pct.toFixed(1)}%`, cx, Math.max(14, y - 4));
      ctx.fillStyle = '#9887a8'; ctx.fillText(`${it.hops}h`, cx, H - 14);
    });
  }

  global.BPCharts = { drawWaterfall, drawConvergence, drawHistogram };
})(window);
