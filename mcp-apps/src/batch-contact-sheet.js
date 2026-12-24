// Blinded triage. Condition labels stay out of the page until the reviewer unblinds, and the review
// records which decisions were made before that.

const QC_TEXT = Object.freeze({
  saturated: 'Saturated', out_of_focus: 'Out of focus', debris: 'Debris', clipped: 'Clipped', low_signal: 'Low signal',
  uneven_illumination: 'Uneven illumination', staining_failure: 'Staining failure', segmentation_failure: 'Segmentation failure', other_qc: 'QC flag',
});
const EXCLUSION_REASONS = [['', 'Choose a reason…'], ['saturated', 'Saturated'], ['out_of_focus', 'Out of focus'], ['debris', 'Debris or artifact'],
  ['clipped', 'Clipped or cropped'], ['staining_failure', 'Staining failure'], ['segmentation_failure', 'Segmentation failure'], ['wrong_sample', 'Wrong or swapped sample'], ['other', 'Other (describe)']];
const ACTIONS = ['accept', 'flag', 'exclude'];

/** Modified z-score above 3.5, among items without a technical flag. Needs four values. */
function valueOutliers(items, key) {
  const pool = items.filter((it) => it.qc.length === 0 && num(it.metrics[key]) !== null);
  const median = (v) => { const s = [...v].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
  if (pool.length < 4) return new Set();
  const mid = median(pool.map((it) => it.metrics[key]));
  const mad = median(pool.map((it) => Math.abs(it.metrics[key] - mid)));
  return new Set(mad > 0 ? pool.filter((it) => (0.6745 * Math.abs(it.metrics[key] - mid)) / mad > 3.5).map((it) => it.id) : []);
}

/** Record one decision. An exclusion without a reason is refused. */
function decide(state, itemId, action, reason, note) {
  if (!ACTIONS.includes(action)) return { state, error: 'Unknown action.' };
  const text = typeof note === 'string' ? note.trim().slice(0, 256) : '';
  if (action === 'exclude') {
    if (!reason || !EXCLUSION_REASONS.some(([code]) => code === reason)) return { state, error: 'Choose a reason before excluding an item.' };
    if (reason === 'other' && !text) return { state, error: 'Describe the reason before excluding an item.' };
  }
  const entry = { itemId, action, reason: action === 'exclude' ? reason : null, note: action === 'exclude' && text ? text : null, blinded: !state.unblinded };
  return { state: { ...state, decisions: { ...state.decisions, [itemId]: entry } } };
}

function reviewActions(state, items, runId) {
  return { schema: 'osi.review-actions/1', runId, unblinded: state.unblinded, itemCount: items.length,
    actions: items.map((it) => state.decisions[it.id]).filter(Boolean) };
}

function readItems(value) {
  if (!Array.isArray(value) || value.length === 0) return null;
  const items = value.map((it, i) => (isObject(it) && typeof it.id === 'string' ? {
    id: it.id,
    label: `Item ${i + 1}${typeof it.sampleId === 'string' && /^S\d{2,4}$/.test(it.sampleId) ? ` (${it.sampleId})` : ''}`,
    outlier: it.outlier === true,
    qc: Array.isArray(it.qc) ? it.qc.map((c) => (Object.hasOwn(QC_TEXT, c) ? c : 'other_qc')) : [],
    calibrated: it.calibration === null || it.calibration === undefined ? null : it.calibration === 'measured',
    metrics: isObject(it.metrics) ? it.metrics : {},
  } : null));
  return items.includes(null) || new Set(items.map((it) => it.id)).size !== items.length ? null : items;
}

function contactSheetView(widget, tools) {
  const { data, runId } = widget;
  const items = readItems(data.items);
  if (!items) return null;
  // Kept in this closure only. Nothing below reads it before `unblinded` is true.
  const conditions = data.items.map((it) => (typeof it.condition === 'string' ? it.condition : null));
  const hasConditions = conditions.some((c) => c !== null);
  const keys = [...new Set(items.flatMap((it) => Object.keys(it.metrics)))].filter((k) => items.some((it) => num(it.metrics[k]) !== null));
  let metric = keys[0] ?? '';
  let state = { unblinded: false, decisions: {} };
  let cursor = 0;
  let confirming = false;

  const grid = el('div', { class: 'grid', role: 'list' });
  const progress = el('span', { class: 'badge', 'aria-live': 'polite' });
  const reason = el('select', { 'aria-label': 'Exclusion reason' }, EXCLUSION_REASONS.map(([value, text]) => el('option', { value }, text)));
  const note = el('input', { type: 'text', maxlength: 256, placeholder: 'Describe the reason', 'aria-label': 'Reason details' });
  const problem = el('span', { class: 'small', role: 'alert' });
  const cards = items.map((_, i) => el('div', { class: 'card', role: 'listitem', tabindex: -1, on: { click: () => { cursor = i; panel.style.display = 'none'; update(); } } }));
  grid.append(...cards);

  function act(action) {
    const result = decide(state, items[cursor].id, action, reason.value, note.value);
    problem.textContent = result.error || '';
    if (result.error) return;
    state = result.state;
    panel.style.display = 'none';
    if (cursor < items.length - 1) cursor += 1;
    update();
    cards[cursor].focus();
  }
  function askReason() {
    reason.value = '';
    note.value = '';
    problem.textContent = '';
    panel.style.display = 'flex';
    update();
    reason.focus();
  }
  const panel = el('div', { class: 'notice row' }, el('b', null, 'Exclude this item:'), reason, note,
    el('button', { type: 'button', on: { click: () => act('exclude') } }, 'Exclude'),
    el('button', { type: 'button', on: { click: () => { panel.style.display = 'none'; cards[cursor].focus(); } } }, 'Cancel'), problem);
  panel.style.display = 'none';

  const reveal = el('button', { type: 'button', disabled: !hasConditions, on: { click: () => {
    if (!confirming) { confirming = true; update(); return; }
    state = { ...state, unblinded: true };
    update();
  } } });
  const send = el('button', { type: 'button', on: { click: () => {
    const review = reviewActions(state, items, runId);
    tools.send(review, `Reviewed ${review.actions.length} of ${items.length} items.`);
  } } }, 'Send review');

  document.onkeydown = (event) => {
    if (event.ctrlKey || event.metaKey || event.altKey || !grid.isConnected) return;
    if (event.target && /^(INPUT|SELECT|TEXTAREA|BUTTON)$/.test(event.target.tagName) && !(event.target.tagName === 'BUTTON' && event.key.length === 1 && event.key !== ' ')) return;
    const key = event.key.toLowerCase();
    const move = { arrowright: 1, arrowdown: 1, arrowleft: -1, arrowup: -1 }[key];
    if (move) { cursor = clamp(cursor + move, 0, items.length - 1); panel.style.display = 'none'; update(); cards[cursor].focus(); }
    else if (key === 'a') act('accept');
    else if (key === 'f') act('flag');
    else if (key === 'x') askReason();
    else return;
    event.preventDefault();
  };

  function update() {
    const outliers = metric ? valueOutliers(items, metric) : new Set();
    items.forEach((it, i) => {
      const decision = state.decisions[it.id];
      if (i === cursor) cards[i].setAttribute('aria-current', 'true'); else cards[i].removeAttribute('aria-current');
      cards[i].setAttribute('tabindex', i === cursor ? '0' : '-1');
      cards[i].replaceChildren(...[
        el('div', { class: 'row' }, el('b', null, it.label), decision ? el('span', { class: 'badge' }, { accept: 'Accepted', flag: 'Flagged', exclude: 'Excluded' }[decision.action]) : null),
        state.unblinded && conditions[i] !== null ? el('div', { class: 'small' }, `Condition: ${conditions[i]}`) : null,
        el('div', { class: 'shade small muted' }, 'Image stays on this computer'),
        metric ? el('div', { class: 'small' }, `${metric}: ${fmt(it.metrics[metric], 4)}`) : null,
        el('div', { class: 'row' }, it.qc.map((c) => el('span', { class: 'badge warn' }, `QC: ${QC_TEXT[c]}`)),
          it.calibrated === false ? el('span', { class: 'badge warn' }, 'UNCALIBRATED') : null,
          outliers.has(it.id) ? el('span', { class: 'badge outlier' }, 'Value outlier') : null,
          it.outlier ? el('span', { class: 'badge outlier' }, 'Outlier in the saved sheet') : null),
      ].filter(Boolean));
    });
    const done = Object.keys(state.decisions).length;
    progress.textContent = `${done} of ${items.length} reviewed`;
    send.disabled = done === 0;
    reveal.disabled = !hasConditions || state.unblinded;
    reveal.textContent = !hasConditions ? 'Condition labels were not sent' : state.unblinded ? 'Unblinded' : confirming ? 'Confirm: unblind this review' : 'Show condition labels';
  }

  update();
  return [
    el('div', { class: 'row' }, progress,
      keys.length ? el('label', { class: 'small' }, 'Metric ', el('select', { on: { change: (e) => { metric = e.target.value; update(); } } }, keys.map((k) => el('option', { value: k }, k)))) : null,
      el('button', { type: 'button', on: { click: () => act('accept') } }, 'Accept (A)'), el('button', { type: 'button', on: { click: () => act('flag') } }, 'Flag (F)'),
      el('button', { type: 'button', on: { click: askReason } }, 'Exclude (X)'), reveal, send),
    el('p', { class: 'small muted' }, 'Technical QC badges are solid. A dashed “Value outlier” badge only marks an unusual number, which is not by itself a reason to exclude.'),
    panel, grid,
  ];
}

const LOGIC = { valueOutliers, decide, reviewActions, readItems };
startWidget({
  name: 'osi-batch-contact-sheet', uri: 'ui://pixelogy/batch-contact-sheet', app: null, title: 'Blinded contact sheet',
  openLabel: 'Open in Desktop Studio', emptyText: 'This result has no contact sheet. Open it in Desktop Studio.', view: contactSheetView,
});
