// Nuclear DAB tiers per cell. Tier rule and H-score follow Pixelogy's nuclear IHC scoring. Membrane
// tiers (HER2, PD-L1) also need staining completeness, which optical density alone cannot give.

const DEFAULT_OD = Object.freeze([0.10, 0.30, 0.60]);
const TIER_COLORS = [OKABE_ITO.sky, OKABE_ITO.green, OKABE_ITO.orange, OKABE_ITO.vermillion];
const TIER_NAMES = ['0', '1+', '2+', '3+'];

const tierOf = (od, t) => (od >= t[2] ? 3 : od >= t[1] ? 2 : od >= t[0] ? 1 : 0);

/** Move one threshold, never past its neighbors. */
const moveThreshold = (t, index, value) => t.map((v, i) => (i === index
  ? clamp(value, index === 0 ? 0 : t[index - 1], index === 2 ? Infinity : t[index + 1]) : v));

/** cells: [x, y, od] rows. */
function scoreCells(cells, t, size) {
  const counts = [0, 0, 0, 0];
  for (const c of cells) counts[tierOf(c[2], t)] += 1;
  return scoreCounts(counts, size);
}

/** counts: cells per tier. Density is null without a measured scale. */
function scoreCounts(counts, { width, height, umPerPx }) {
  const total = counts.reduce((a, b) => a + b, 0);
  const share = (n) => (total ? (100 * n) / total : null);
  const areaMm2 = umPerPx !== null && width > 0 && height > 0 ? width * height * umPerPx * umPerPx * 1e-6 : null;
  return {
    total,
    counts,
    percent: counts.map(share),
    positivePercent: share(total - counts[0]),
    hScore: total ? (100 * (counts[1] + 2 * counts[2] + 3 * counts[3])) / total : null,
    cellsPerMm2: areaMm2 === null ? null : total / areaMm2,
  };
}

const MARKERS = Object.freeze({ ki67: 'Ki-67', er_pr: 'ER or PR' });

const tierTiles = (s) => [
  tile('H-score (0 to 300)', fmt(s.hScore)), tile('Positive cells', s.positivePercent === null ? 'n/a' : `${fmt(s.positivePercent)}%`),
  tile('Cells', s.total), tile('Cells per mm²', fmt(s.cellsPerMm2), s.cellsPerMm2 === null ? 'needs um_per_px' : 'whole image, not only tissue')];

const tierRows = (s) => [el('thead', null, el('tr', null, ['Tier', 'Cells', 'Share'].map((h) => el('th', { scope: 'col' }, h)))),
  el('tbody', null, TIER_NAMES.map((name, i) => el('tr', null,
    el('th', { scope: 'row' }, el('span', { class: 'swatch', color: TIER_COLORS[i] }), name),
    el('td', null, s.counts[i]), el('td', null, s.percent[i] === null ? 'n/a' : `${fmt(s.percent[i])}%`))))];

const histologyNotes = (data, umPerPx, thresholds) => [
  el('div', { class: 'row' }, calibrationBadge(umPerPx), el('span', { class: 'badge' }, 'Nuclear DAB'),
    Object.hasOwn(MARKERS, data.marker) ? el('span', { class: 'badge' }, MARKERS[data.marker]) : null, thresholds ? el('span', { class: 'badge' }, thresholds) : null),
  umPerPx === null ? el('p', { class: 'notice' }, 'UNCALIBRATED: this image has no measured scale, so cells per mm² cannot be computed.') : null,
  Object.hasOwn(MARKERS, data.marker) ? null : el('p', { class: 'notice' }, 'This result does not name the stained marker. Nuclear tiers do not apply to HER2 or PD-L1.'),
];

/** The saved tiers of a run without per-cell values. Thresholds cannot be moved. */
function tierSummaryView(data, counts, size) {
  const s = scoreCounts(counts, size);
  return [
    ...histologyNotes(data, size.umPerPx, 'Tiers as saved'),
    el('p', { class: 'small muted' }, data.rowsOmitted === 'too_many' ? 'This run has too many cells to show one by one, so these are its saved tier counts.'
      : 'This run saved tier counts without per-cell optical densities, so the thresholds cannot be moved here.'),
    el('div', { class: 'tiles' }, tierTiles(s)), el('table', null, tierRows(s)),
  ].filter(Boolean);
}

function histologyView(widget, tools) {
  const { data, umPerPx, runId } = widget;
  const cells = numericRows(data.cells, 3);
  const width = num(data.width);
  const height = num(data.height);
  const saved = countList(data.tierCounts, 4);
  if (data.compartment !== 'nuclear') return null;
  if (data.cells === null && saved) return tierSummaryView(data, saved, { width, height, umPerPx });
  if (!cells || !(width > 0) || !(height > 0)) return null;
  const given = Array.isArray(data.thresholds) && data.thresholds.length === 3 && data.thresholds.every((v, i, all) => num(v) !== null && v >= (i ? all[i - 1] : 0));
  const start = given ? [...data.thresholds] : [...DEFAULT_OD];
  let thresholds = start;
  const top = Math.max(1, start[2] * 1.5, cells.reduce((m, c) => Math.max(m, c[2]), 0));

  const tiles = el('div', { class: 'tiles', 'aria-live': 'polite' });
  const table = el('table', null);
  const canvas = el('canvas', { role: 'img', 'aria-label': 'Cells by staining tier' });
  const outputs = TIER_NAMES.slice(1).map(() => el('b', null));
  const sliders = TIER_NAMES.slice(1).map((name, i) => el('input', { type: 'range', min: 0, max: top, step: 0.005, value: start[i], 'aria-label': `${name} threshold`,
    on: { input: (e) => { thresholds = moveThreshold(thresholds, i, Number(e.target.value)); e.target.value = String(thresholds[i]); update(); } } }));

  function update() {
    const s = scoreCells(cells, thresholds, { width, height, umPerPx });
    tiles.replaceChildren(...tierTiles(s));
    table.replaceChildren(...tierRows(s));
    outputs.forEach((o, i) => { o.textContent = `OD ≥ ${thresholds[i].toFixed(3)}`; });
    draw();
  }
  function draw() {
    const s = (canvas.clientWidth || 600) / width;
    paint(canvas, Math.round(height * s), (ctx, w, h, ink) => {
      for (const c of cells) {
        const tier = tierOf(c[2], thresholds);
        ctx.beginPath();
        ctx.arc(c[0] * s, c[1] * s, 3 + tier, 0, 2 * Math.PI);
        ctx.fillStyle = TIER_COLORS[tier];
        ctx.fill();
        ctx.lineWidth = 1;
        ctx.strokeStyle = ink.ink;
        ctx.stroke();
      }
    });
  }

  const reset = el('button', { type: 'button', on: { click: () => { thresholds = start; sliders.forEach((n, i) => { n.value = String(start[i]); }); update(); } } }, 'Reset');
  const send = el('button', { type: 'button', on: { click: () => {
    const s = scoreCells(cells, thresholds, { width, height, umPerPx });
    tools.send({ schema: 'osi.threshold-review/1', runId, compartment: 'nuclear', thresholdsOd: [...thresholds], tierCounts: s.counts, positivePercent: s.positivePercent, hScore: s.hScore },
      `Reviewed OD thresholds: ${thresholds.map((v) => v.toFixed(3)).join(', ')}.`);
  } } }, 'Send thresholds');

  tools.onRedraw(draw);
  update();
  const first = scoreCells(cells, start, { width, height, umPerPx });
  return [
    ...histologyNotes(data, umPerPx, given ? null : 'Pixelogy default thresholds'),
    saved && saved.some((n, i) => n !== first.counts[i])
      ? el('p', { class: 'notice' }, `The run saved an H-score of ${fmt(scoreCounts(saved, { umPerPx: null }).hScore)}, with ${saved.join(', ')} cells in tiers 0 to 3+. It used other thresholds than the ones shown here.`) : null,
    tiles,
    el('div', { class: 'split' },
      el('div', null, canvas, el('p', { class: 'small muted' }, 'Cell positions only: the image stays on this computer. Larger marks are stronger tiers.')),
      el('div', null, sliders.map((input, i) => el('label', { class: 'slider small' }, `${TIER_NAMES[i + 1]} `, outputs[i], input)), table, el('div', { class: 'row' }, reset, send))),
  ].filter(Boolean);
}

const LOGIC = { tierOf, moveThreshold, scoreCells, scoreCounts };
startWidget({
  name: 'osi-histology-inspector', uri: 'ui://pixelogy/histology-inspector', app: 'pixelogy', title: 'Histology inspector',
  openLabel: 'Open in Pixelogy', emptyText: 'This result has no per-cell optical densities. Open it in Pixelogy.',
  unsupportedText: 'These tiers apply only to nuclear DAB stains. Membrane scoring (HER2, PD-L1) needs staining completeness, not only optical density. Open this result in Pixelogy.', view: histologyView,
});
