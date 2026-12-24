// Shared by every widget. build.mjs inlines this file ahead of the widget's own script.

const PROTOCOL_VERSION = '2026-01-26';
const OKABE_ITO = Object.freeze({
  orange: '#E69F00', sky: '#56B4E9', green: '#009E73', yellow: '#F0E442',
  blue: '#0072B2', vermillion: '#D55E00', purple: '#CC79A7', black: '#000000',
});
const DEEP_LINK = /^openscienceinfra:\/\/open\/([a-z][a-z0-9-]{1,63})(\?[A-Za-z0-9._~%=&-]*)?$/;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

function fmt(value, digits = 3) {
  if (num(value) === null) return 'n/a';
  if (value !== 0 && (Math.abs(value) >= 1e6 || Math.abs(value) < 1e-3)) return value.toExponential(digits - 1);
  return String(Number(value.toPrecision(Math.max(digits, Math.ceil(Math.log10(Math.abs(value) + 1))))));
}

// ---- DOM. Text only ever reaches the page through textContent. ----

const TAGS = new Set(['main', 'section', 'header', 'footer', 'div', 'span', 'p', 'h1', 'h2', 'b', 'code', 'button',
  'label', 'input', 'select', 'option', 'canvas', 'table', 'thead', 'tbody', 'tr', 'th', 'td']);
const ATTRS = new Set(['class', 'type', 'min', 'max', 'step', 'value', 'role', 'tabindex', 'scope', 'maxlength',
  'placeholder', 'disabled', 'selected', 'width', 'height', 'name']);

function el(tag, props, ...children) {
  if (!TAGS.has(tag)) throw new Error('Element is not allowed');
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'on') {
      for (const [type, handler] of Object.entries(value)) node.addEventListener(type, handler);
    } else if (key === 'color') {
      node.style.backgroundColor = value;
    } else if (ATTRS.has(key) || /^aria-[a-z]+$/.test(key) || /^data-[a-z]+$/.test(key)) {
      node.setAttribute(key, value === true ? '' : String(value));
    } else {
      throw new Error('Attribute is not allowed');
    }
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false).map((c) =>
    typeof c === 'object' ? c : document.createTextNode(String(c))));
  return node;
}

const tile = (label, value, note) => el('div', { class: 'tile' }, el('span', { class: 'small muted' }, label),
  el('b', null, value), note ? el('span', { class: 'small muted' }, note) : null);

// ---- Payload ----

/** Only a measured, positive scale counts. A missing scale never becomes 1.0. */
function readCalibration(cal) {
  const um = isObject(cal) ? num(cal.umPerPx) : null;
  return isObject(cal) && cal.status === 'measured' && um !== null && um > 0 ? um : null;
}

function calibrationBadge(umPerPx) {
  return umPerPx === null
    ? el('span', { class: 'badge warn' }, 'UNCALIBRATED')
    : el('span', { class: 'badge' }, `${fmt(umPerPx, 4)} um_per_px`);
}

/** Rows of finite numbers, or null if any row is malformed: a partial data set would bias counts. */
function numericRows(value, minWidth, maxWidth = minWidth) {
  if (!Array.isArray(value)) return null;
  const ok = value.every((r) => Array.isArray(r) && r.length >= minWidth && r.length <= maxWidth
    && r.every((c) => num(c) !== null));
  return ok ? value : null;
}

/** Whole numbers from zero up, for counts saved without their rows. */
const countList = (value, length) => (Array.isArray(value) && value.length === length && value.every((n) => Number.isSafeInteger(n) && n >= 0) ? value : null);

const kindOf = (uri) => uri.slice(uri.lastIndexOf('/') + 1);

/**
 * The view for a payload, or null. The payload can name it by `kind`, by the result's
 * `_meta.ui.widgetKind` and by `uri`. All names that are given must mean the same view.
 */
function pickView(widget, meta, views) {
  const names = [widget.kind, isObject(meta) && isObject(meta.ui) ? meta.ui.widgetKind : undefined].filter((n) => n !== undefined && n !== null);
  if (widget.uri !== undefined) names.push(Object.keys(views).find((k) => views[k].uri === widget.uri));
  const [name] = names;
  return typeof name === 'string' && names.every((n) => n === name) && Object.hasOwn(views, name) ? views[name] : null;
}

/** The `osi_open_gui` result, from structuredContent or from its text copy, and the view for it. */
function readPayload(result, views) {
  if (!isObject(result)) return { error: 'The host sent no result.' };
  let body = result.structuredContent;
  if (!isObject(body)) {
    const text = Array.isArray(result.content) ? result.content.find((c) => isObject(c) && c.type === 'text') : null;
    try { body = JSON.parse(text.text); } catch { body = null; }
  }
  if (result.isError === true) {
    return { error: isObject(body) && /^[A-Z_]{2,64}$/.test(body.code) ? `The request was refused: ${body.code}` : 'The request failed.' };
  }
  if (!isObject(body)) return { error: 'This result has no data for this view.' };
  const widget = isObject(body.widget) ? body.widget : isObject(body.data) ? body.data.widget : undefined;
  if (widget === undefined) return { error: 'This result has no data for this view.', body };
  if (!isObject(widget) || widget.schema !== 'osi.widget/1') return { error: 'This result has no data for this view.' };
  const view = pickView(widget, result._meta, views);
  return view ? { body, widget, view } : { error: 'This result belongs to another view.' };
}

/** A link is opened only if it is an OpenScienceInfra link for the expected app. */
function safeDeepLink(uri, app) {
  const match = typeof uri === 'string' ? DEEP_LINK.exec(uri) : null;
  if (match && (app === null || match[1] === app)) return uri;
  return app === null ? null : `openscienceinfra://open/${app}?studio=${app}`;
}

// ---- MCP Apps bridge: JSON-RPC 2.0 over postMessage ----

function createBridge({ name, onToolInput, onToolResult, onToolCancelled, onContext }) {
  const pending = new Map();
  const host = { connected: false, capabilities: {}, context: {} };
  let nextId = 1;
  const post = (message) => window.parent.postMessage({ jsonrpc: '2.0', ...message }, '*');
  const notify = (method, params) => post({ method, params });

  function request(method, params, timeoutMs = 60000) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error('The host did not answer.'));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      post({ id, method, params });
    });
  }

  function mergeContext(context) {
    if (!isObject(context)) return;
    Object.assign(host.context, context);
    if (context.theme === 'dark' || context.theme === 'light') {
      document.documentElement.setAttribute('data-theme', context.theme);
    }
    const variables = isObject(context.styles) && isObject(context.styles.variables) ? context.styles.variables : {};
    for (const [key, value] of Object.entries(variables)) {
      // Colors and font names only: url() would be a request, even if the CSP blocks it.
      if (/^--(color|font|border)-[a-z0-9-]+$/.test(key) && typeof value === 'string' && !/url\s*\(|[;{}\\]/i.test(value)) {
        document.documentElement.style.setProperty(key, value);
      }
    }
    onContext();
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent) return;
    const message = event.data;
    if (!isObject(message) || message.jsonrpc !== '2.0') return;
    if (typeof message.method !== 'string') {
      const entry = pending.get(message.id);
      if (!entry) return;
      pending.delete(message.id);
      clearTimeout(entry.timer);
      if (message.error !== undefined) entry.reject(new Error('The host refused the request.'));
      else entry.resolve(message.result);
      return;
    }
    const params = isObject(message.params) ? message.params : {};
    if (message.id !== undefined) {
      if (message.method === 'ping' || message.method === 'ui/resource-teardown') post({ id: message.id, result: {} });
      else post({ id: message.id, error: { code: -32601, message: 'Method not found' } });
    } else if (message.method === 'ui/notifications/tool-input') onToolInput(params.arguments);
    else if (message.method === 'ui/notifications/tool-result') onToolResult(params);
    else if (message.method === 'ui/notifications/tool-cancelled') onToolCancelled();
    else if (message.method === 'ui/notifications/host-context-changed') mergeContext(params);
  });

  async function connect() {
    if (window.parent === window) throw new Error('Open this view from an MCP Apps host.');
    const result = await request('ui/initialize', {
      protocolVersion: PROTOCOL_VERSION,
      appInfo: { name, version: '1.0.0' },
      appCapabilities: { availableDisplayModes: ['inline', 'fullscreen'] },
    });
    host.connected = true;
    if (isObject(result)) {
      if (isObject(result.hostCapabilities)) host.capabilities = result.hostCapabilities;
      mergeContext(result.hostContext);
    }
    notify('ui/notifications/initialized', {});
    if (typeof ResizeObserver === 'function') {
      let last = '';
      new ResizeObserver(() => {
        const box = document.documentElement.getBoundingClientRect();
        const size = { width: Math.ceil(box.width), height: Math.ceil(box.height) };
        if (`${size.width}x${size.height}` === last) return;
        last = `${size.width}x${size.height}`;
        notify('ui/notifications/size-changed', size);
      }).observe(document.documentElement);
    }
  }

  return { host, request, connect };
}

// ---- Canvas ----

const inks = () => (document.documentElement.getAttribute('data-theme') === 'dark'
  ? { surface: '#1c1b1a', ink: '#f5f5f4', muted: '#b8b2ac', grid: '#3a3734' }
  : { surface: '#ffffff', ink: '#1c1917', muted: '#57534e', grid: '#e7e5e4' });

/** Draw at device resolution. `draw(ctx, width, height, inks)` works in CSS pixels. */
function paint(canvas, height, draw) {
  const width = Math.max(200, canvas.clientWidth || 600);
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  canvas.style.height = `${height}px`;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  const ink = inks();
  ctx.fillStyle = ink.surface;
  ctx.fillRect(0, 0, width, height);
  ctx.font = '12px system-ui, sans-serif';
  draw(ctx, width, height, ink);
}

function ticks(lo, hi, count = 5) {
  const raw = (hi - lo) / count;
  if (!(raw > 0)) return [lo];
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw);
  const out = [];
  for (let i = Math.ceil(lo / step); i * step <= hi + step * 1e-9; i += 1) out.push(Number((i * step).toPrecision(12)));
  return out;
}

/** Draw recessive axes in `box` and return the data-to-pixel scales. */
function drawAxes(ctx, box, xDomain, yDomain, { xLabel, yLabel }, ink) {
  const sx = (x) => box.x + ((x - xDomain[0]) / (xDomain[1] - xDomain[0] || 1)) * box.w;
  const sy = (y) => box.y + box.h - ((y - yDomain[0]) / (yDomain[1] - yDomain[0] || 1)) * box.h;
  ctx.lineWidth = 1;
  ctx.strokeStyle = ink.grid;
  ctx.fillStyle = ink.muted;
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (const t of ticks(yDomain[0], yDomain[1], Math.max(2, Math.floor(box.h / 28)))) {
    ctx.beginPath(); ctx.moveTo(box.x, sy(t)); ctx.lineTo(box.x + box.w, sy(t)); ctx.stroke();
    ctx.fillText(fmt(t), box.x - 6, sy(t));
  }
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  for (const t of ticks(xDomain[0], xDomain[1], Math.max(2, Math.floor(box.w / 80)))) ctx.fillText(fmt(t), sx(t), box.y + box.h + 6);
  ctx.strokeStyle = ink.muted;
  ctx.beginPath(); ctx.moveTo(box.x, box.y + box.h); ctx.lineTo(box.x + box.w, box.y + box.h); ctx.stroke();
  if (xLabel) ctx.fillText(xLabel, box.x + box.w / 2, box.y + box.h + 22);
  ctx.textAlign = 'left';
  if (yLabel) ctx.fillText(yLabel, box.x, box.y - 16);
  return { sx, sy };
}

const paddedDomain = (values, pad = 0.06) => {
  const lo = Math.min(...values);
  const hi = Math.max(...values);
  const room = (hi - lo || Math.abs(hi) || 1) * pad;
  return [lo - room, hi + room];
};

// ---- Page frame ----

/**
 * Start a widget. `spec.view(payload, tools)` returns nodes for the page; `spec.app` is the studio that
 * may be opened, or null for a view used by every studio. A page for several views has `spec.views`,
 * by kind, in place of `spec.view`.
 */
function startWidget(spec) {
  const views = spec.views || { [kindOf(spec.uri)]: spec };
  const root = document.getElementById('app');
  const title = el('h1', null, spec.title);
  const status = el('p', { class: 'small muted', role: 'status', 'aria-live': 'polite' }, 'Connecting to the host…');
  const body = el('div', null);
  const link = el('code', { class: 'small' });
  let args = null;
  let payload = null;
  let view = spec;
  let redraw = () => {};
  const say = (text) => { status.textContent = text; };

  const refresh = el('button', { type: 'button', disabled: true, on: { click: async () => {
    refresh.disabled = true;
    say('Reading the result again…');
    try {
      show(await bridge.request('tools/call', { name: 'osi_open_gui', arguments: args }));
    } catch (error) { say(error.message); }
    refresh.disabled = false;
  } } }, 'Refresh');

  const open = el('button', { type: 'button', class: 'primary', disabled: true, on: { click: async () => {
    const url = safeDeepLink(payload && payload.uri, view.app);
    if (!url) return;
    try {
      const answer = await bridge.request('ui/open-link', { url });
      if (isObject(answer) && answer.isError) throw new Error('The host refused the request.');
      say('Asked the host to open Desktop Studio.');
    } catch {
      link.textContent = url;
      say('The host did not open the link. Copy it into your browser to open Desktop Studio:');
    }
  } } }, spec.openLabel);

  const tools = {
    say,
    /** Hand structured review data to the assistant. Nothing is written to the study here. */
    async send(structuredContent, text) {
      try {
        await bridge.request('ui/update-model-context', { structuredContent, content: [{ type: 'text', text }] });
        say('Sent to the assistant. Nothing has been changed in your study.');
        return true;
      } catch (error) { say(error.message); return false; }
    },
    onRedraw(fn) { redraw = fn; },
  };

  /** Clear the page of the last result, with its drawing and its shortcut keys. */
  function empty(message) {
    redraw = () => {};
    document.onkeydown = null;
    body.replaceChildren(el('div', { class: 'empty' }, message));
  }

  function show(result) {
    const read = readPayload(result, views);
    view = read.view || spec;
    title.textContent = view.title;
    open.textContent = view.openLabel;
    link.textContent = '';
    say('');
    // A page for every studio also opens for studios without a view here. Their link still works.
    payload = read.error ? (spec.views && read.body) || null : read.body;
    open.disabled = !payload || safeDeepLink(payload.uri, view.app) === null;
    if (read.error) { empty(payload ? spec.emptyText : read.error); return; }
    const { widget } = read;
    const messages = {
      too_large: 'This result is too large to preview here. Open it in Desktop Studio.',
      invalid: 'Some values in this result are malformed, so no numbers are shown.',
      unsupported: view.unsupportedText,
    };
    if (widget.status !== 'ready' || !isObject(widget.data)) {
      empty((Object.hasOwn(messages, widget.status) && messages[widget.status]) || view.emptyText);
      if (isObject(widget.metrics)) body.append(...simulated(widget), metricsTable(widget.metrics));
      return;
    }
    empty('');
    const nodes = view.view({ ...widget, umPerPx: readCalibration(widget.calibration), runId: typeof payload.runId === 'string' ? payload.runId : null }, tools);
    if (!nodes) { empty(messages.invalid); return; }
    body.replaceChildren(...simulated(widget), ...nodes);
    redraw();
  }

  const bridge = createBridge({
    name: spec.name,
    onToolInput: (value) => {
      if (isObject(value) && typeof value.app === 'string' && typeof value.target === 'string') args = value;
      refresh.disabled = args === null || !isObject(bridge.host.capabilities.serverTools);
    },
    onToolResult: show,
    onToolCancelled: () => empty('The request was cancelled.'),
    onContext: () => redraw(),
  });

  root.replaceChildren(
    el('header', { class: 'head' }, title, el('div', { class: 'row' }, refresh, open)),
    body,
    el('footer', { class: 'foot small muted' }, status, link,
      el('p', null, 'Research use only. This view gets no image pixels and shows no file names.')),
  );
  empty('Waiting for a result.');
  window.addEventListener('resize', () => redraw());
  bridge.connect().then(() => { if (!payload) say('Connected.'); }, (error) => say(error.message));
}

const simulated = (widget) => (widget.simulated === true
  ? [el('p', { class: 'notice' }, 'SIMULATED: a stub made up these numbers without analyzing any data. Do not use them.')] : []);

function metricsTable(metrics) {
  const rows = Object.entries(metrics).filter(([, v]) => num(v) !== null);
  return rows.length === 0 ? '' : el('section', null, el('h2', null, 'Run metrics'), el('table', null, el('tbody', null,
    rows.map(([k, v]) => el('tr', null, el('th', { scope: 'row' }, k), el('td', null, fmt(v, 4)))))));
}
