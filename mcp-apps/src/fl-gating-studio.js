// Fluorescence gates with linear spillover correction. Conventions follow CytoCount:
// raw = M · true with M[target][source], a cell is positive at or above the gate.

const BINS = 32;
const SINGULAR_DET_EPS = 1e-6;

/** Gauss-Jordan inverse with partial pivoting, or null if the matrix is singular. */
function invertMatrix(matrix) {
  const n = matrix.length;
  const a = matrix.map((row, i) => [...row, ...row.map((_, j) => (i === j ? 1 : 0))]);
  let det = 1;
  for (let c = 0; c < n; c += 1) {
    let p = c;
    for (let r = c + 1; r < n; r += 1) if (Math.abs(a[r][c]) > Math.abs(a[p][c])) p = r;
    if (p !== c) { [a[p], a[c]] = [a[c], a[p]]; det = -det; }
    det *= a[c][c];
    if (!Number.isFinite(det) || a[c][c] === 0) return null;
    const pivot = a[c][c];
    for (let j = 0; j < 2 * n; j += 1) a[c][j] /= pivot;
    for (let r = 0; r < n; r += 1) {
      if (r === c) continue;
      const f = a[r][c];
      for (let j = 0; j < 2 * n; j += 1) a[r][j] -= f * a[c][j];
    }
  }
  return Math.abs(det) < SINGULAR_DET_EPS ? null : a.map((row) => row.slice(n));
}

function compensate(events, matrix) {
  if (matrix.every((row, i) => row.every((v, j) => v === (i === j ? 1 : 0)))) return events;
  const inverse = invertMatrix(matrix);
  return inverse && events.map((e) => inverse.map((row) => row.reduce((sum, v, j) => sum + v * e[j], 0)));
}

/** The top bin also holds the brightest ~1%. */
function histogram32(values, gate) {
  const sorted = [...values].sort((x, y) => x - y);
  const at = (p) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] : 0);
  const min = Math.min(0, at(0.005));
  const max = Math.max(at(0.99) * 1.05, gate * 2, min + 1);
  const counts = new Array(BINS).fill(0);
  for (const v of sorted) counts[clamp(Math.floor(((v - min) / (max - min)) * BINS), 0, BINS - 1)] += 1;
  return { min, max, counts };
}

/** Counts of cells positive in each channel, in every set of two or more channels, and in none. */
function gateEvents(events, gates) {
  const k = gates.length;
  const combos = new Array(1 << k).fill(0);
  for (const e of events) combos[gates.reduce((bits, g, i) => (e[i] >= g ? bits | (1 << i) : bits), 0)] += 1;
  const share = (n) => ({ count: n, percent: events.length ? (100 * n) / events.length : null });
  const having = (want) => share(combos.reduce((n, c, b) => ((b & want) === want ? n + c : n), 0));
  const sets = combos.map((_, b) => b).filter((b) => (b & (b - 1)) !== 0);
  const members = (b) => gates.map((_, i) => i).filter((i) => b & (1 << i));
  return {
    total: events.length,
    channels: gates.map((_, i) => having(1 << i)),
    coexpression: sets.map((b) => ({ members: members(b), ...having(b) })).sort((x, y) => x.members.length - y.members.length),
    negative: share(combos[0]),
  };
}

/** Percent positive when only bins are known. The gate moves to the lower edge of its bin. */
function gateHistogram(histogram, gate) {
  const size = (histogram.max - histogram.min) / BINS;
  const bin = clamp(Math.round((gate - histogram.min) / size), 0, BINS);
  const total = histogram.counts.reduce((a, b) => a + b, 0);
  const count = histogram.counts.slice(bin).reduce((a, b) => a + b, 0);
  return { gate: histogram.min + bin * size, total, count, percent: total ? (100 * count) / total : null };
}

const readHistograms = (value) => (Array.isArray(value) && value.length > 0 && value.length <= 4 && value.every((h) => isObject(h)
  && num(h.min) !== null && num(h.max) !== null && h.max > h.min && Array.isArray(h.counts) && h.counts.length === BINS
  && h.counts.every((c) => Number.isInteger(c) && c >= 0)) ? value : null);

function gatingView(widget, tools) {
  const { data, runId, umPerPx } = widget;
  const binned = data.events === undefined;
  const histograms = binned ? readHistograms(data.histograms) : null;
  const k = binned ? (histograms || []).length : (Array.isArray(data.events) && Array.isArray(data.events[0]) ? data.events[0].length : 0);
  const events = binned ? null : numericRows(data.events, Math.max(1, k));
  if (k < 1 || k > 4 || (binned ? !histograms : !events)) return null;
  const names = Array.from({ length: k }, (_, i) => (Array.isArray(data.channels) && typeof data.channels[i] === 'string' ? data.channels[i].slice(0, 16) : `Ch ${i + 1}`));
  const column = (rows, i) => rows.map((e) => e[i]);
  const median = (v) => [...v].sort((x, y) => x - y)[Math.floor(v.length / 2)] ?? 0;
  const given = Array.isArray(data.thresholds) && data.thresholds.length === k && data.thresholds.every((t) => num(t) !== null);
  const gates = names.map((_, i) => (given ? data.thresholds[i] : binned ? (histograms[i].min + histograms[i].max) / 2 : median(column(events, i))));
  const start = [...gates];
  const matrix = names.map((_, i) => names.map((__, j) => (i === j ? 1 : 0)));
  const supplied = numericRows(data.spillover, k);
  if (!binned && supplied && supplied.length === k) supplied.forEach((row, i) => row.forEach((v, j) => { if (i !== j) matrix[i][j] = clamp(v, 0, 0.95); }));
  const domains = names.map((_, i) => (binned ? histograms[i] : histogram32(column(events, i), start[i])));

  const warning = el('p', { class: 'notice' }, 'These spillover values cannot be inverted. The last valid correction is shown.');
  const table = el('table', { 'aria-live': 'polite' });
  const canvases = names.map((name) => el('canvas', { role: 'img', 'aria-label': `${name} histogram` }));
  let corrected = binned ? null : compensate(events, matrix) || events;

  function results() {
    return binned ? { total: null, channels: histograms.map((h, i) => gateHistogram(h, gates[i])), coexpression: [], negative: null } : gateEvents(corrected, gates);
  }
  function update() {
    if (!binned) {
      const next = compensate(events, matrix);
      warning.style.display = next ? 'none' : 'block';
      if (next) corrected = next;
    } else warning.style.display = 'none';
    const r = results();
    const row = (label, v) => el('tr', null, el('th', { scope: 'row' }, label), el('td', null, v.count), el('td', null, v.percent === null ? 'n/a' : `${fmt(v.percent)}%`));
    table.replaceChildren(
      el('thead', null, el('tr', null, ['Gate', 'Cells', '% positive'].map((h) => el('th', { scope: 'col' }, h)))),
      el('tbody', null, r.channels.map((c, i) => row(`${names[i]}+`, c)),
        r.coexpression.map((c) => row(c.members.map((m) => `${names[m]}+`).join(' '), c)), r.negative ? row('All negative', r.negative) : null),
    );
    draw();
  }
  function draw() {
    canvases.forEach((canvas, i) => paint(canvas, 150, (ctx, w, h, ink) => {
      const { min, max } = domains[i];
      const shown = binned ? domains[i] : { min, max, counts: new Array(BINS).fill(0) };
      if (!binned) for (const e of corrected) shown.counts[clamp(Math.floor(((e[i] - min) / (max - min)) * BINS), 0, BINS - 1)] += 1;
      const box = { x: 44, y: 22, w: w - 56, h: h - 60 };
      const { sx, sy } = drawAxes(ctx, box, [min, max], [0, Math.max(1, ...shown.counts)], { xLabel: `${names[i]} intensity`, yLabel: 'Cells' }, ink);
      const size = (max - min) / BINS;
      const gate = binned ? gateHistogram(histograms[i], gates[i]).gate : gates[i];
      shown.counts.forEach((c, b) => {
        ctx.fillStyle = min + (b + 0.5) * size >= gate ? OKABE_ITO.vermillion : OKABE_ITO.sky;
        ctx.fillRect(sx(min + b * size) + 1, sy(c), Math.max(1, box.w / BINS - 2), sy(0) - sy(c));
      });
      ctx.strokeStyle = ink.ink;
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(sx(gate), box.y); ctx.lineTo(sx(gate), box.y + box.h); ctx.stroke();
    }));
  }

  const slider = (label, value, min, max, step, format, set) => {
    const out = el('b', null, format(value));
    return el('label', { class: 'slider small' }, `${label} `, out, el('input', { type: 'range', min, max, step, value, 'aria-label': label,
      on: { input: (e) => { const v = Number(e.target.value); set(v); out.textContent = format(v); update(); } } }));
  };
  const spill = binned || k < 2 ? null : el('section', null, el('h2', null, 'Spillover'), names.flatMap((target, i) => names.map((source, j) => (i === j ? null
    : slider(`${source} into ${target}`, matrix[i][j], 0, 0.95, 0.005, (v) => `${fmt(100 * v)}%`, (v) => { matrix[i][j] = v; })))));
  const send = el('button', { type: 'button', on: { click: () => {
    const r = results();
    tools.send({ schema: 'osi.gate-review/1', runId, channels: names, thresholds: [...gates], spillover: binned ? null : matrix.map((row) => [...row]),
      percentPositive: r.channels.map((c) => c.percent), coexpression: r.coexpression }, `Reviewed gates for ${names.join(', ')}.`);
  } } }, 'Send gates');

  tools.onRedraw(draw);
  update();
  return [
    el('div', { class: 'row' }, calibrationBadge(umPerPx), el('span', { class: 'badge' }, binned ? 'From 32 bins' : `${events.length} cells`), send),
    given ? null : el('p', { class: 'notice' }, 'No gates came with this result. The sliders start at an arbitrary middle value, not at a control-based gate.'),
    binned ? el('p', { class: 'notice' }, 'Only histograms were sent, so gates move in whole bins. Spillover and co-expression need per-cell values.') : null,
    warning,
    el('div', { class: 'split' },
      el('div', null, names.map((name, i) => el('section', null, canvases[i],
        slider(`${name} gate`, gates[i], domains[i].min, domains[i].max, (domains[i].max - domains[i].min) / 400, (v) => fmt(v), (v) => { gates[i] = v; })))),
      el('div', null, table, spill)),
  ].filter(Boolean);
}

const LOGIC = { invertMatrix, compensate, histogram32, gateEvents, gateHistogram };
startWidget({
  name: 'osi-fl-gating-studio', uri: 'ui://cytocount/fl-gating-studio', app: 'cytocount', title: 'Fluorescence gating',
  openLabel: 'Open in CytoCount', emptyText: 'This result has no fluorescence intensities. Open it in CytoCount.', view: gatingView,
});
