// Marker review for one counting image. Formulas follow CytoCount's counting engine.

const Z95 = 1.96;
const ZERO_COUNT_UPPER_95 = -Math.log(0.025); // exact Poisson upper limit when no cell is counted

function wilson95(successes, total) {
  if (!(total > 0)) return null;
  const z = 1.959963984540054;
  const p = successes / total;
  const denom = 1 + (z * z) / total;
  const center = p + (z * z) / (2 * total);
  const half = z * Math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total);
  return [100 * Math.max(0, (center - half) / denom), 100 * Math.min(1, (center + half) / denom)];
}

/** markers: [x, y, live] rows, live is 1 or 0. */
const summarizeSlide = ({ markers, viabilityAvailable, ...rest }) => summarizeCounts({
  ...rest,
  total: markers.length,
  live: viabilityAvailable ? markers.filter((m) => m[2] === 1).length : null,
});

/**
 * live is null without a viability stain. Concentration is null without a measured scale, a chamber
 * depth, and an explicit dilution factor >= 1; count, CV and viability do not depend on them.
 */
function summarizeCounts({ total, live, width, height, umPerPx, depthMm, dilution }) {
  const error = total > 0 ? Z95 * Math.sqrt(total) : null;
  const countCi = total > 0 ? [Math.max(0, total - error), total + error] : [0, ZERO_COUNT_UPPER_95];
  const areaMm2 = umPerPx !== null && width > 0 && height > 0 ? width * height * umPerPx * umPerPx * 1e-6 : null;
  const validDepth = num(depthMm) !== null && depthMm > 0;
  const validDilution = num(dilution) !== null && dilution >= 1;
  const perCell = areaMm2 !== null && validDepth && validDilution ? (1000 * dilution) / (depthMm * areaMm2) : null;
  const scaled = (n) => (perCell === null || n === null ? null : n * perCell);
  return {
    total,
    live,
    dead: live === null ? null : total - live,
    cvPercent: total > 0 ? 100 / Math.sqrt(total) : null,
    countCi,
    viabilityPercent: live !== null && total > 0 ? (100 * live) / total : null,
    viabilityCi: live === null ? null : wilson95(live, total),
    areaMm2,
    perMl: scaled(total),
    livePerMl: scaled(live),
    perMlCi: perCell === null ? null : countCi.map(scaled),
  };
}

function concentrationWhy(umPerPx, depthMm, dilution) {
  if (umPerPx === null) return 'needs um_per_px';
  if (!(num(depthMm) !== null && depthMm > 0)) return 'needs chamber depth';
  if (!(num(dilution) !== null && dilution >= 1)) return 'needs dilution factor';
  return 'needs image size';
}

function nearestMarker(markers, x, y, maxDistance) {
  let best = -1;
  let bestDistance = maxDistance;
  markers.forEach((m, i) => {
    const d = Math.hypot(m[0] - x, m[1] - y);
    if (d <= bestDistance) { best = i; bestDistance = d; }
  });
  return best;
}

/** One edit on a copy of the markers. Returns the same array if nothing changes. */
function editMarkers(markers, mode, x, y, reach) {
  const hit = nearestMarker(markers, x, y, reach);
  if (mode === 'live' || mode === 'dead') return [...markers, [x, y, mode === 'live' ? 1 : 0]];
  if (hit < 0) return markers;
  if (mode === 'delete') return markers.filter((_, i) => i !== hit);
  return markers.map((m, i) => (i === hit ? [m[0], m[1], m[2] === 1 ? 0 : 1] : m));
}

function slideTiles(s, viability, why) {
  return [
    tile('Cells', s.total, viability ? `${s.live} live, ${s.dead} dead` : null),
    tile('Counting CV (Poisson)', s.cvPercent === null ? 'n/a' : `${fmt(s.cvPercent)}%`, `95% CI ${fmt(s.countCi[0])} to ${fmt(s.countCi[1])} cells`),
    tile('Viability', s.viabilityPercent === null ? 'n/a' : `${fmt(s.viabilityPercent)}%`,
      !viability ? 'no viability stain' : s.viabilityCi ? `95% CI ${fmt(s.viabilityCi[0])} to ${fmt(s.viabilityCi[1])}%` : 'no cells'),
    tile('Cells per mL, whole image area', s.perMl === null ? 'n/a' : fmt(s.perMl), s.perMlCi === null ? why : `95% CI ${fmt(s.perMlCi[0])} to ${fmt(s.perMlCi[1])}`),
    tile('Live cells per mL, whole image area', s.livePerMl === null ? 'n/a' : fmt(s.livePerMl), !viability ? 'no viability stain' : s.livePerMl === null ? why : null),
  ];
}

const uncalibratedSlide = (umPerPx) => (umPerPx === null
  ? el('p', { class: 'notice' }, 'UNCALIBRATED: this image has no measured scale, so cells per mL cannot be computed. Set the scale in CytoCount.') : null);

/** Saved totals of a run without cell positions. There is nothing to correct here. */
function countSummaryView({ data, umPerPx, metrics }, viability, tools) {
  const [total] = countList([data.counts.total], 1) || [];
  const live = viability ? (countList([data.counts.live], 1) || [])[0] : null;
  if (total === undefined || live === undefined || live > total) return null;
  if (data.dilutionFactor !== undefined && data.dilutionFactor !== null && !(num(data.dilutionFactor) !== null && data.dilutionFactor >= 1)) {
    return null;
  }
  const depthMm = num(data.chamberDepthMm);
  const dilution = num(data.dilutionFactor);
  const s = summarizeCounts({ total, live, width: num(data.width), height: num(data.height), umPerPx, depthMm, dilution });
  tools.setSummary(() => ({
    total: s.total,
    live: s.live,
    dead: s.dead,
    cvPercent: s.cvPercent,
    viabilityPercent: s.viabilityPercent,
    cellsPerMl: s.perMl,
    chamberDepthMm: depthMm,
    dilutionFactor: dilution,
  }));
  return [
    el('div', { class: 'row' }, calibrationBadge(umPerPx), el('span', { class: 'badge' }, 'Totals as saved')),
    uncalibratedSlide(umPerPx),
    el('p', { class: 'small muted' }, data.rowsOmitted === 'too_many' ? 'This run has too many cells to show one by one, so these are its saved totals.'
      : 'This run saved totals without cell positions, so markers cannot be shown or corrected here.'),
    el('div', { class: 'tiles' }, slideTiles(s, viability, concentrationWhy(umPerPx, depthMm, dilution))),
    isObject(metrics) ? metricsTable(metrics) : null,
  ].filter(Boolean);
}

function slideView(widget, tools) {
  const { data, umPerPx, runId } = widget;
  const width = num(data.width);
  const height = num(data.height);
  const viability = data.viabilityAvailable === true;
  if (data.markers === null && isObject(data.counts)) return countSummaryView(widget, viability, tools);
  const rows = numericRows(data.markers, viability ? 3 : 2, viability ? 3 : 2);
  if (!rows || !(width > 0) || !(height > 0)) return null;
  if (viability && rows.some((m) => m[2] !== 0 && m[2] !== 1)) return null;
  if (data.dilutionFactor !== undefined && data.dilutionFactor !== null && !(num(data.dilutionFactor) !== null && data.dilutionFactor >= 1)) {
    return null;
  }
  const original = rows.map((m) => [m[0], m[1], viability ? m[2] : 1]);
  let markers = original;
  let history = [];
  let mode = 'toggle';
  let selected = -1;
  let depth = num(data.chamberDepthMm);
  let dilution = num(data.dilutionFactor);

  const current = () => summarizeSlide({ markers, width, height, umPerPx, depthMm: depth, dilution, viabilityAvailable: viability });
  const tiles = el('div', { class: 'tiles', 'aria-live': 'polite' });
  const canvas = el('canvas', { role: 'img', tabindex: 0, 'aria-label': 'Cell markers' });
  const edited = el('span', { class: 'small muted' });
  const undo = el('button', { type: 'button', on: { click: () => { if (history.length) { markers = history.pop(); selected = -1; update(); } } } }, 'Undo');
  const reset = el('button', { type: 'button', on: { click: () => { if (markers !== original) apply(original); } } }, 'Reset');

  tools.setSummary(() => {
    const s = current();
    return {
      total: s.total,
      live: s.live,
      dead: s.dead,
      cvPercent: s.cvPercent,
      viabilityPercent: s.viabilityPercent,
      cellsPerMl: s.perMl,
      chamberDepthMm: depth,
      dilutionFactor: dilution,
    };
  });
  tools.onEscape(() => {
    if (selected < 0) return false;
    selected = -1;
    update();
    return true;
  });

  function apply(next) {
    if (next === markers) return;
    history = [...history.slice(-99), markers];
    markers = next;
    selected = Math.min(selected, markers.length - 1);
    update();
  }

  const modeButtons = [['toggle', 'Toggle Live ↔ Dead', viability], ['live', viability ? 'Add live' : 'Add cell', true],
    ['dead', 'Add dead', viability], ['delete', 'Delete', true]].filter((m) => m[2]).map(([id, text]) =>
    el('button', { type: 'button', 'data-mode': id, on: { click: () => { mode = id; update(); } } }, text));
  if (!viability) mode = 'live';

  canvas.addEventListener('click', (event) => {
    const box = canvas.getBoundingClientRect();
    const vp = fitViewport(canvas, width, height);
    const x = (event.clientX - box.left - vp.offsetX) / vp.scale;
    const y = (event.clientY - box.top - vp.offsetY) / vp.scale;
    if (x < 0 || y < 0 || x > width || y > height) return;
    apply(editMarkers(markers, mode, x, y, 14 / vp.scale));
  });
  canvas.addEventListener('keydown', (event) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
    if (step && markers.length) {
      selected = (selected + step + markers.length) % markers.length;
      tools.say(`Marker ${selected + 1} of ${markers.length}${viability ? ` (${markers[selected][2] === 1 ? 'live' : 'dead'})` : ''}.`);
    } else if ((event.key === 't' || event.key === 'T' || event.key === 'Enter') && selected >= 0 && viability) {
      apply(markers.map((m, i) => (i === selected ? [m[0], m[1], m[2] === 1 ? 0 : 1] : m)));
      tools.say(`Marker ${selected + 1} set to ${markers[selected][2] === 1 ? 'live' : 'dead'}.`);
    } else if ((event.key === 'Delete' || event.key === 'Backspace') && selected >= 0) {
      apply(markers.filter((_, i) => i !== selected));
      tools.say(`Removed marker (${markers.length} remaining).`);
    } else if (event.key === 'Escape') {
      tools.dismissOverlays();
      event.preventDefault();
      return;
    } else return;
    event.preventDefault();
    update();
  });

  const numberInput = (label, value, min, placeholder, set) => el('label', { class: 'small' }, `${label} `, el('input', {
    type: 'number', min, step: 'any', value: value ?? '', placeholder,
    on: { input: (e) => { const v = Number(e.target.value); set(e.target.value !== '' && Number.isFinite(v) && v >= min ? v : null); update(); } },
  }));

  const send = el('button', { type: 'button', on: { click: () => {
    const s = current();
    tools.send({ schema: 'osi.count-review/1', runId, calibration: umPerPx === null ? 'refused' : 'measured', original: original.length,
      total: s.total, live: s.live, dead: s.dead, cvPercent: s.cvPercent, viabilityPercent: s.viabilityPercent,
      cellsPerMl: s.perMl, cellsPerMlCi95: s.perMlCi, chamberDepthMm: depth, dilutionFactor: dilution },
    `Reviewed count: ${s.total} cells (was ${original.length}).`);
  } } }, 'Send reviewed count');

  function update() {
    const s = current();
    const why = concentrationWhy(umPerPx, depth, dilution);
    tiles.replaceChildren(...slideTiles(s, viability, why));
    for (const b of modeButtons) b.setAttribute('aria-pressed', String(b.getAttribute('data-mode') === mode));
    undo.disabled = history.length === 0;
    reset.disabled = markers === original;
    edited.textContent = markers === original ? 'As counted.' : 'Edited here, not saved.';
    canvas.setAttribute('aria-label', `${s.total} cell markers. Arrow keys select a marker${viability ? ', Enter or T toggles live or dead' : ''}, Delete removes it, Escape clears selection.`);
    draw();
  }

  function draw() {
    const vp = fitViewport(canvas, width, height);
    paint(canvas, vp.height, (ctx, w, h, ink) => {
      markers.forEach((m, i) => {
        const x = vp.offsetX + m[0] * vp.scale;
        const y = vp.offsetY + m[1] * vp.scale;
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = !viability ? OKABE_ITO.blue : m[2] === 1 ? OKABE_ITO.green : OKABE_ITO.vermillion;
        if (viability && m[2] === 0) {
          drawShape(ctx, 2, x, y, 6);
          ctx.stroke();
          ctx.beginPath();
          ctx.moveTo(x - 4, y - 4); ctx.lineTo(x + 4, y + 4); ctx.moveTo(x + 4, y - 4); ctx.lineTo(x - 4, y + 4);
          ctx.stroke();
        } else {
          drawShape(ctx, !viability ? 1 : 0, x, y, 5);
          ctx.stroke();
        }
        if (i === selected) { ctx.strokeStyle = ink.ink; ctx.lineWidth = 1.5; ctx.strokeRect(x - 10, y - 10, 20, 20); }
      });
    });
  }

  tools.onRedraw(draw);
  update();
  return [
    el('div', { class: 'row' }, calibrationBadge(umPerPx), edited),
    uncalibratedSlide(umPerPx),
    tiles,
    el('div', { class: 'row' }, modeButtons, undo, reset),
    el('p', { class: 'small muted' }, viability ? '○ live   ✕ dead' : '○ cell', '. Positions only: the image stays on this computer.'),
    canvas,
    el('div', { class: 'row' }, numberInput('Chamber depth (mm)', depth, 0.000001, 'e.g. 0.1', (v) => { depth = v; }),
      numberInput('Dilution factor', dilution, 1, 'required for cells/mL', (v) => { dilution = v; }), send),
  ].filter(Boolean);
}

const LOGIC = { summarizeSlide, summarizeCounts, wilson95, nearestMarker, editMarkers };
startWidget({
  name: 'osi-slide-reviewer', uri: 'ui://cytocount/slide-reviewer', app: 'cytocount', title: 'Slide reviewer',
  openLabel: 'Open in CytoCount', emptyText: 'This result has no cell positions to review. Open it in CytoCount.', view: slideView,
});
