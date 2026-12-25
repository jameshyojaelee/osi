// Dose-response curve and residuals. Equations follow SigCurve's catalog, with X = log10(concentration).
// Excluding a point here changes the residual statistics only. The curve is refitted in SigCurve.

const log1pExp = (t) => (t > 35 ? t : t < -35 ? Math.exp(t) : t > 0 ? t + Math.log1p(Math.exp(-t)) : Math.log1p(Math.exp(t)));

function evaluateCurve(model, p, x) {
  const s = model === '5pl' ? p.s : 1;
  if (!(s > 0) || Math.abs(p.hillSlope) < 1e-12) return NaN;
  let xb = p.logEC50;
  if (model === '5pl') {
    const t = Math.LN2 / s;
    xb += (t > 35 ? t / Math.LN10 : Math.log10(Math.expm1(t))) / p.hillSlope;
  }
  return p.bottom + (p.top - p.bottom) * Math.exp(-s * log1pExp((xb - x) * p.hillSlope * Math.LN10));
}

/** points: [x, y] rows. excluded: Set of row numbers. The curve stays fixed. */
function residualStats(model, params, points, excluded, freeParameters = model === '5pl' ? 5 : 4) {
  const residuals = points.map(([x, y]) => y - evaluateCurve(model, params, x));
  const used = points.map((_, i) => i).filter((i) => !excluded.has(i));
  const sse = used.reduce((sum, i) => sum + residuals[i] ** 2, 0);
  const mean = used.reduce((sum, i) => sum + points[i][1], 0) / used.length;
  const sst = used.reduce((sum, i) => sum + (points[i][1] - mean) ** 2, 0);
  const df = used.length - freeParameters;
  return {
    residuals,
    n: used.length,
    sse: used.length ? sse : null,
    syx: df > 0 ? Math.sqrt(sse / df) : null,
    rSquared: used.length && sst > 0 ? 1 - sse / sst : null,
  };
}

const REASONS = [['', 'Choose a reason…'], ['pipetting_error', 'Pipetting error'], ['instrument_error', 'Instrument error'],
  ['contamination', 'Contamination'], ['edge_effect', 'Plate edge effect'], ['above_detection_range', 'Outside the detection range']];

function curveView(widget, tools) {
  const { data, runId } = widget;
  const model = data.model === '5pl' ? '5pl' : data.model === '4pl' ? '4pl' : null;
  const params = isObject(data.params) ? data.params : {};
  const names = ['bottom', 'top', 'logEC50', 'hillSlope', ...(model === '5pl' ? ['s'] : [])];
  const rows = numericRows(data.points, 2, 3);
  if (!model || !rows || rows.length === 0 || names.some((n) => num(params[n]) === null) || !Number.isFinite(evaluateCurve(model, params, params.logEC50))) return null;
  if (rows.some((r) => r.length === 3 && r[2] !== 0 && r[2] !== 1)) return null;

  const pointRefs = Array.isArray(data.pointRefs) && data.pointRefs.length === rows.length
    && data.pointRefs.every((ref) => Array.isArray(ref) && ref.length === 2 && Number.isInteger(ref[0]) && ref[0] >= 0 && Number.isInteger(ref[1]) && ref[1] >= 0)
    ? data.pointRefs
    : null;

  const linear = data.xScale === 'linear';
  const kept = rows.filter((r) => !linear || r[0] > 0);
  const dropped = rows.length - kept.length;
  if (kept.length === 0) return null;
  const sourceIndex = rows.map((_, i) => i).filter((i) => !linear || rows[i][0] > 0);
  const points = kept.map((r) => [linear ? Math.log10(r[0]) : r[0], r[1]]);
  const original = new Set(kept.map((r, i) => (r[2] === 1 ? i : -1)).filter((i) => i >= 0));
  let excluded = new Set(original);
  let focusedPoint = -1;
  // A constrained fit has fewer free parameters than its model.
  const free = Number.isInteger(data.freeParameters) && data.freeParameters >= 1 && data.freeParameters <= names.length ? data.freeParameters : names.length;
  const fitted = residualStats(model, params, points, original, free);
  const span = Math.max(...points.map((p) => p[1])) - Math.min(...points.map((p) => p[1])) || 1;
  const savedResiduals = Array.isArray(data.residuals) && data.residuals.length === rows.length ? data.residuals : [];
  const differs = sourceIndex.some((from, i) => num(savedResiduals[from]) !== null && Math.abs(savedResiduals[from] - fitted.residuals[i]) > 1e-6 * span);
  const xLabel = `log10 concentration${typeof data.xUnit === 'string' ? ` (${data.xUnit})` : ''}`;
  const yLabel = `Response${typeof data.yUnit === 'string' ? ` (${data.yUnit})` : ''}`;

  const tiles = el('div', { class: 'tiles', 'aria-live': 'polite' });
  const curve = el('canvas', { role: 'img', tabindex: 0, 'aria-label': 'Fitted curve and data points' });
  const residual = el('canvas', { role: 'img', 'aria-label': 'Residuals' });
  const tbody = el('tbody', null);
  const reason = el('select', { 'aria-label': 'Reason for the change', on: { change: () => update() } }, REASONS.map(([value, text]) => el('option', { value }, text)));
  const changed = () => points.map((_, i) => i).filter((i) => excluded.has(i) !== original.has(i));
  const toggle = (i) => { excluded = new Set(excluded); if (!excluded.delete(i)) excluded.add(i); update(); };
  const buttons = points.map((p, i) => el('button', { type: 'button', on: { click: () => toggle(i) } }));
  const cells = points.map(() => el('td', null));
  tbody.append(...points.map((p, i) => el('tr', null, el('td', null, fmt(p[0], 4)), el('td', null, fmt(p[1], 4)), cells[i], el('td', null, buttons[i]))));
  const send = el('button', { type: 'button', on: { click: () => {
    const list = changed();
    const changes = list.map((i) => {
      const from = sourceIndex[i];
      const ref = pointRefs ? pointRefs[from] : null;
      return ref
        ? { point: from, rowIndex: ref[0], subcolumnIndex: ref[1], exclude: excluded.has(i) }
        : { point: from, exclude: excluded.has(i) };
    });
    tools.send({ schema: 'osi.exclusion-proposal/1', runId, reason: reason.value, curveRefitted: false, changes },
      `Proposed ${list.length} point exclusion change(s) for the next SigCurve fit.`);
  } } }, 'Propose changes');

  tools.setSummary(() => {
    const s = residualStats(model, params, points, excluded, free);
    return {
      model,
      params: Object.fromEntries(names.map((n) => [n, params[n]])),
      pointsUsed: s.n,
      droppedZeroOrNegativeDose: dropped,
      sse: dropped ? null : s.sse,
      syx: dropped ? null : s.syx,
      rSquared: dropped ? null : s.rSquared,
    };
  });
  tools.onEscape(() => {
    if (focusedPoint < 0) return false;
    focusedPoint = -1;
    draw();
    return true;
  });

  const xDomain = paddedDomain([...points.map((p) => p[0]), params.logEC50]);
  const steps = Array.from({ length: 161 }, (_, i) => xDomain[0] + (i / 160) * (xDomain[1] - xDomain[0]));
  const yDomain = paddedDomain([...points.map((p) => p[1]), ...steps.map((x) => evaluateCurve(model, params, x))]);
  const frame = (w, h) => ({ x: 62, y: 24, w: w - 78, h: h - 66 });
  let hits = [];

  function mark(ctx, x, y, out, focused, ink) {
    ctx.lineWidth = 2;
    if (out) {
      drawShape(ctx, 1, x, y, 5);
      ctx.strokeStyle = OKABE_ITO.vermillion;
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(x - 4, y - 4); ctx.lineTo(x + 4, y + 4); ctx.moveTo(x + 4, y - 4); ctx.lineTo(x - 4, y + 4);
      ctx.stroke();
    } else {
      drawShape(ctx, 0, x, y, 5);
      ctx.fillStyle = OKABE_ITO.blue;
      ctx.fill();
      ctx.strokeStyle = ink.surface;
      ctx.stroke();
    }
    if (focused) {
      ctx.strokeStyle = ink.ink;
      ctx.lineWidth = 1.5;
      ctx.strokeRect(x - 9, y - 9, 18, 18);
    }
  }
  function draw() {
    paint(curve, 300, (ctx, w, h, ink) => {
      const { sx, sy } = drawAxes(ctx, frame(w, h), xDomain, yDomain, { xLabel, yLabel }, ink);
      ctx.strokeStyle = OKABE_ITO.orange;
      ctx.lineWidth = 2;
      ctx.beginPath();
      steps.forEach((x, i) => ctx[i ? 'lineTo' : 'moveTo'](sx(x), sy(evaluateCurve(model, params, x))));
      ctx.stroke();
      hits = points.map((p) => [sx(p[0]), sy(p[1])]);
      points.forEach((p, i) => mark(ctx, hits[i][0], hits[i][1], excluded.has(i), i === focusedPoint, ink));
    });
    paint(residual, 180, (ctx, w, h, ink) => {
      const limit = Math.max(...fitted.residuals.map(Math.abs)) || 1;
      const { sx, sy } = drawAxes(ctx, frame(w, h), xDomain, [-1.1 * limit, 1.1 * limit], { xLabel, yLabel: 'Residual' }, ink);
      ctx.strokeStyle = ink.muted;
      ctx.beginPath(); ctx.moveTo(sx(xDomain[0]), sy(0)); ctx.lineTo(sx(xDomain[1]), sy(0)); ctx.stroke();
      points.forEach((p, i) => mark(ctx, sx(p[0]), sy(fitted.residuals[i]), excluded.has(i), i === focusedPoint, ink));
    });
  }
  curve.addEventListener('click', (event) => {
    const box = curve.getBoundingClientRect();
    const near = hits.map(([x, y], i) => [Math.hypot(event.clientX - box.left - x, event.clientY - box.top - y), i]).sort((a, b) => a[0] - b[0])[0];
    if (near && near[0] <= 14) { focusedPoint = near[1]; toggle(near[1]); }
  });
  curve.addEventListener('keydown', (event) => {
    const move = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
    if (move && points.length) {
      focusedPoint = focusedPoint < 0 ? 0 : (focusedPoint + move + points.length) % points.length;
      draw();
      tools.say(`Point ${focusedPoint + 1} (${excluded.has(focusedPoint) ? 'excluded' : 'included'}): log10 X ${fmt(points[focusedPoint][0], 4)}, Y ${fmt(points[focusedPoint][1], 4)}.`);
      event.preventDefault();
    } else if ((event.key === 'Enter' || event.key === ' ') && focusedPoint >= 0) {
      toggle(focusedPoint);
      tools.say(`Point ${focusedPoint + 1} ${excluded.has(focusedPoint) ? 'excluded' : 'included'}.`);
      event.preventDefault();
    } else if (event.key === 'Escape') {
      tools.dismissOverlays();
      event.preventDefault();
    }
  });
  function update() {
    const s = residualStats(model, params, points, excluded, free);
    const statNote = (was) => (dropped ? `${dropped} x≤0 omitted` : changed().length ? `was ${was}` : null);
    tiles.replaceChildren(
      tile('Points used', s.n, changed().length ? `was ${fitted.n}` : dropped ? `${dropped} x≤0 omitted` : null),
      tile('Sum of squares', dropped ? 'n/a' : fmt(s.sse, 4), statNote(fmt(fitted.sse, 4))),
      tile('Sy.x', dropped ? 'n/a' : fmt(s.syx, 4), statNote(fmt(fitted.syx, 4))),
      tile('R²', dropped ? 'n/a' : fmt(s.rSquared, 4), statNote(fmt(fitted.rSquared, 4))),
      tile('Log EC50 or IC50', fmt(params.logEC50, 4), 'not refitted'),
    );
    points.forEach((_, i) => {
      cells[i].textContent = fmt(s.residuals[i]);
      buttons[i].textContent = excluded.has(i) ? 'Include' : 'Exclude';
      buttons[i].setAttribute('aria-pressed', String(excluded.has(i)));
      buttons[i].setAttribute('aria-label', `${excluded.has(i) ? 'Include' : 'Exclude'} point ${i + 1}`);
    });
    send.disabled = changed().length === 0 || reason.value === '';
    draw();
  }

  tools.onRedraw(draw);
  update();
  return [
    el('div', { class: 'row' }, el('span', { class: 'badge' }, `${model.toUpperCase()} fit`),
      data.fitCount > 1 ? el('span', { class: 'badge' }, `Fit ${fmt(data.fitIndex)} of ${fmt(data.fitCount)} in this file`) : null, el('span', { class: 'badge' }, 'Preview: the curve is not refitted'), el('span', { class: 'badge' }, 'Unweighted statistics')),
    el('p', { class: 'small muted' }, `Sum of squares, Sy.x and R² are unweighted, with ${free} free parameter${free === 1 ? '' : 's'}. A weighted SigCurve fit reports other values.`),
    data.converged === false ? el('p', { class: 'notice' }, 'This fit did not converge. Do not use its parameters.') : null,
    data.ambiguous === true ? el('p', { class: 'notice' }, 'SigCurve marked this fit as ambiguous: the data do not pin down every parameter.') : null,
    differs ? el('p', { class: 'notice' }, 'The residuals saved with this fit differ from the residuals of this curve. Check the fit in SigCurve.') : null,
    data.excludedNotListed > 0 ? el('p', { class: 'notice' }, `${fmt(data.excludedNotListed)} excluded point(s) are not in this file, so they are not shown.`) : null,
    data.xScale === 'log10' || linear ? null : el('p', { class: 'notice' }, 'The X scale was not stated. This view reads X as log10 concentration.'),
    dropped ? el('p', { class: 'notice' }, `${dropped} point(s) with zero or negative concentration cannot be shown on a log axis, so global SSE, Sy.x and R² are withheld here.`) : null,
    tiles, curve, residual,
    el('h2', null, 'Points'),
    el('div', { class: 'scroll' }, el('table', null, el('thead', null, el('tr', null, [xLabel, yLabel, 'Residual', ''].map((h) => el('th', { scope: 'col' }, h)))), tbody)),
    el('div', { class: 'row' }, reason, send),
  ].filter(Boolean);
}

const LOGIC = { evaluateCurve, residualStats };
startWidget({
  name: 'osi-curve-inspector', uri: 'ui://sigcurve/curve-inspector', app: 'sigcurve', title: 'Curve inspector',
  openLabel: 'Open in SigCurve', emptyText: 'This result has no fitted curve. Open it in SigCurve.',
  unsupportedText: 'This view shows 4PL and 5PL dose-response fits only. Open this fit in SigCurve.', view: curveView,
});
