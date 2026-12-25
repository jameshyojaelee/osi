// Shared by every widget. build.mjs inlines this file ahead of the widget's own script.

const PROTOCOL_VERSION = '2026-01-26';
const OKABE_ITO = Object.freeze({
  orange: '#E69F00', sky: '#56B4E9', green: '#009E73', yellow: '#F0E442',
  blue: '#0072B2', vermillion: '#D55E00', purple: '#CC79A7', black: '#000000',
});
const APP_SLUG_RE = /^[a-z][a-z0-9-]{1,63}$/;
const STEP_ID_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const OPAQUE_ID_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const SAFE_METRIC_KEY_RE = /^[A-Za-z0-9_]{1,64}$/;
const DEEP_LINK = /^openscienceinfra:\/\/open\/([a-z][a-z0-9-]{1,63})(\?[A-Za-z0-9._~%=&-]*)?$/;
const SAFE_COLOR_VALUE = /^(?:#[0-9a-fA-F]{3,8}|(?:rgb|rgba|hsl|hsla|oklch|oklab|lab|lch)\([0-9a-zA-Z .,/%+-]{1,64}\)|[a-zA-Z]{3,24}|\d+(?:\.\d+)?px\s+(?:solid|dashed|dotted)\s+#[0-9a-fA-F]{3,8})$/;
const SAFE_FONT_VALUE = /^[A-Za-z0-9 ,"'_-]{1,128}$/;
const FORBIDDEN_CSS_TOKENS = /(?:image-set|-webkit-image-set|var|calc|expression|attr|env)\s*\(|[;{}\\]|\/\/|\/\*/i;

const MAX_CANVAS_CSS_W = 1200;
const MAX_CANVAS_CSS_H = 900;
const MAX_CANVAS_PIXELS = 4_000_000;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

function fmt(value, digits = 3) {
  if (num(value) === null) return 'n/a';
  if (value !== 0 && (Math.abs(value) >= 1e6 || Math.abs(value) < 1e-3)) return value.toExponential(digits - 1);
  return String(Number(value.toPrecision(Math.max(digits, Math.ceil(Math.log10(Math.abs(value) + 1))))));
}

// ---- DOM. Text only ever reaches the page through textContent. ----

const TAGS = new Set(['main', 'section', 'header', 'footer', 'div', 'span', 'p', 'h1', 'h2', 'b', 'code', 'pre', 'button',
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
    } else if (ATTRS.has(key) || /^aria-[a-z-]+$/.test(key) || /^data-[a-z0-9-]+$/.test(key)) {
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
    ? el('span', { class: 'badge warn', 'data-shape': 'diamond' }, 'UNCALIBRATED')
    : el('span', { class: 'badge ok', 'data-shape': 'circle' }, `${fmt(umPerPx, 4)} um_per_px`);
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

function validDeepLinkQuery(query, expectedApp) {
  if (!query || query === '?') return true;
  const seen = new Set();
  for (const pair of query.slice(1).split('&')) {
    if (!pair) return false;
    const eq = pair.indexOf('=');
    if (eq <= 0) return false;
    const key = pair.slice(0, eq);
    if (seen.has(key)) return false;
    seen.add(key);
    let val;
    try { val = decodeURIComponent(pair.slice(eq + 1)); } catch { return false; }
    if (key === 'studio') {
      if (val !== expectedApp) return false;
    } else if (key === 'step') {
      if (!STEP_ID_RE.test(val)) return false;
    } else if (key === 'runId' || key === 'inputId') {
      if (!OPAQUE_ID_RE.test(val)) return false;
    } else {
      return false;
    }
  }
  return true;
}

/** A link is opened only if it is an OpenScienceInfra link for the expected app with closed query parameters. */
function safeDeepLink(uri, viewApp, payloadApp = null) {
  const requiredApp = viewApp || (typeof payloadApp === 'string' && APP_SLUG_RE.test(payloadApp) ? payloadApp : null);
  const match = typeof uri === 'string' ? DEEP_LINK.exec(uri) : null;
  if (match && requiredApp !== null && match[1] === requiredApp && validDeepLinkQuery(match[2] || '', requiredApp)) {
    return uri;
  }
  return viewApp ? `openscienceinfra://open/${viewApp}?studio=${viewApp}` : null;
}

function cleanToolArgs(value) {
  if (!isObject(value)) return null;
  if (typeof value.app !== 'string' || !APP_SLUG_RE.test(value.app)) return null;
  if (typeof value.target !== 'string' || value.target.length === 0 || value.target.length > 512 || /[\u0000-\u001f\u007f]/.test(value.target)) {
    return null;
  }
  const out = { app: value.app, target: value.target };
  if (value.step !== undefined && value.step !== null) {
    if (typeof value.step !== 'string' || !STEP_ID_RE.test(value.step)) return null;
    out.step = value.step;
  }
  return out;
}

function isSafeCssVar(key, value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 128) return false;
  if (value.toLowerCase().includes('url(') || FORBIDDEN_CSS_TOKENS.test(value)) return false;
  return key.startsWith('--font-') ? SAFE_FONT_VALUE.test(value) : SAFE_COLOR_VALUE.test(value);
}

// ---- MCP Apps bridge: JSON-RPC 2.0 over postMessage with origin pinning ----

function createBridge({ name, onToolInput, onToolResult, onToolCancelled, onContext }) {
  const pending = new Map();
  const host = { connected: false, origin: null, capabilities: Object.create(null), context: Object.create(null) };
  let initRequestId = null;
  let nextId = 1;

  const targetOrigin = () => (host.origin && host.origin !== 'null' ? host.origin : '*');
  const post = (message) => window.parent.postMessage({ jsonrpc: '2.0', ...message }, targetOrigin());
  const notify = (method, params) => post({ method, params });

  function request(method, params, timeoutMs = 60000) {
    const id = nextId++;
    if (method === 'ui/initialize') initRequestId = id;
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
    if (context.theme === 'dark' || context.theme === 'light') {
      host.context.theme = context.theme;
      document.documentElement.setAttribute('data-theme', context.theme);
    }
    const variables = isObject(context.styles) && isObject(context.styles.variables) ? context.styles.variables : {};
    const cleanVars = Object.create(null);
    for (const [key, value] of Object.entries(variables)) {
      if (/^--(color|font|border)-[a-z0-9-]+$/.test(key) && isSafeCssVar(key, value)) {
        cleanVars[key] = value;
        document.documentElement.style.setProperty(key, value);
      }
    }
    host.context.variables = cleanVars;
    onContext();
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent) return;
    const evOrigin = typeof event.origin === 'string' && event.origin.length > 0 ? event.origin : null;
    if (evOrigin === null) return;
    if (host.origin !== null && evOrigin !== host.origin) return;

    const message = event.data;
    if (!isObject(message) || message.jsonrpc !== '2.0') return;
    if (typeof message.method !== 'string') {
      const entry = pending.get(message.id);
      if (!entry) return;
      if (!host.connected && message.id !== initRequestId) return;
      if (message.id === initRequestId && message.error === undefined) {
        host.origin = evOrigin;
      }
      pending.delete(message.id);
      clearTimeout(entry.timer);
      if (message.error !== undefined) entry.reject(new Error('The host refused the request.'));
      else entry.resolve(message.result);
      return;
    }

    // Refuse all inbound requests and notifications until ui/initialize handshake completes.
    if (!host.connected) return;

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

/** Fit an image coordinate space (imgW x imgH) safely inside a bounded viewport without aspect-ratio OOM. */
function fitViewport(canvas, imgW, imgH, minH = 140, maxH = 720) {
  const availW = clamp(canvas.clientWidth || 600, 200, MAX_CANVAS_CSS_W);
  const scale = Math.min(availW / imgW, maxH / imgH);
  const height = clamp(Math.round(imgH * scale), minH, maxH);
  const offsetX = Math.max(0, (availW - imgW * scale) / 2);
  const offsetY = Math.max(0, (height - imgH * scale) / 2);
  return { scale, height, offsetX, offsetY };
}

/** Draw at device resolution with strict CSS and total backing-pixel caps. */
function paint(canvas, height, draw) {
  const width = clamp(canvas.clientWidth || 600, 200, MAX_CANVAS_CSS_W);
  const safeHeight = clamp(Math.round(height) || 200, 80, MAX_CANVAS_CSS_H);
  const rawRatio = clamp(num(window.devicePixelRatio) || 1, 1, 3);
  const maxRatio = Math.sqrt(MAX_CANVAS_PIXELS / (width * safeHeight));
  const ratio = Math.min(rawRatio, Math.max(0.5, maxRatio));
  canvas.width = Math.max(1, Math.round(width * ratio));
  canvas.height = Math.max(1, Math.round(safeHeight * ratio));
  canvas.style.height = `${safeHeight}px`;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  const ink = inks();
  ctx.fillStyle = ink.surface;
  ctx.fillRect(0, 0, width, safeHeight);
  ctx.font = '12px system-ui, sans-serif';
  draw(ctx, width, safeHeight, ink);
}

/** Draw an Okabe-Ito CVD-safe geometric glyph on a 2D canvas: 0=circle, 1=square, 2=diamond, 3=triangle. */
function drawShape(ctx, shapeIndex, x, y, r) {
  ctx.beginPath();
  if (shapeIndex === 1) {
    ctx.rect(x - r, y - r, 2 * r, 2 * r);
  } else if (shapeIndex === 2) {
    ctx.moveTo(x, y - r * 1.25);
    ctx.lineTo(x + r * 1.25, y);
    ctx.lineTo(x, y + r * 1.25);
    ctx.lineTo(x - r * 1.25, y);
    ctx.closePath();
  } else if (shapeIndex === 3) {
    ctx.moveTo(x, y - r * 1.3);
    ctx.lineTo(x + r * 1.2, y + r);
    ctx.lineTo(x - r * 1.2, y + r);
    ctx.closePath();
  } else {
    ctx.arc(x, y, r, 0, 2 * Math.PI);
  }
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

function sanitizeMetricsMap(metrics) {
  if (!isObject(metrics)) return null;
  const out = Object.create(null);
  for (const [k, v] of Object.entries(metrics)) {
    if (Object.hasOwn(metrics, k) && SAFE_METRIC_KEY_RE.test(k) && k !== '__proto__' && k !== 'constructor' && k !== 'prototype' && num(v) !== null) {
      out[k] = v;
    }
  }
  return Object.keys(out).length ? out : null;
}

function buildSanitizedSummary(payload, view, currentWidget, viewSummaryFn) {
  const app = view.app || (payload && typeof payload.app === 'string' && APP_SLUG_RE.test(payload.app) ? payload.app : null);
  const runId = payload && typeof payload.runId === 'string' && OPAQUE_ID_RE.test(payload.runId) ? payload.runId : null;
  const umPerPx = currentWidget ? readCalibration(currentWidget.calibration) : null;
  return {
    schema: 'osi.widget-summary/1',
    app,
    widgetKind: currentWidget && typeof currentWidget.uri === 'string' ? kindOf(currentWidget.uri) : null,
    status: currentWidget && typeof currentWidget.status === 'string' ? currentWidget.status : 'empty',
    simulated: currentWidget ? currentWidget.simulated !== false : false,
    runId,
    calibration: { status: umPerPx !== null ? 'measured' : 'refused', umPerPx },
    metrics: currentWidget ? sanitizeMetricsMap(currentWidget.metrics) : null,
    summary: typeof viewSummaryFn === 'function' ? viewSummaryFn() : null,
  };
}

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
  const status = el('p', { class: 'small muted', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' }, 'Connecting to the host…');
  const body = el('div', null);
  const link = el('code', { class: 'small' });
  const summaryPreview = el('pre', { class: 'small summary-box', 'data-summary-json': 'true' });
  summaryPreview.style.display = 'none';

  let args = null;
  let inputFresh = false;
  let payload = null;
  let currentWidget = null;
  let view = spec;
  let redraw = () => {};
  let summaryGetter = null;
  let escapeHandler = null;
  const say = (text) => { status.textContent = text; };

  function syncRefreshButton() {
    refresh.disabled = args === null || !(Object.hasOwn(bridge.host.capabilities, 'serverTools') && isObject(bridge.host.capabilities.serverTools));
  }

  function dismissOverlays() {
    let dismissed = false;
    if (summaryPreview.style.display !== 'none') {
      summaryPreview.style.display = 'none';
      summaryPreview.textContent = '';
      dismissed = true;
    }
    if (link.textContent) {
      link.textContent = '';
      dismissed = true;
    }
    if (typeof escapeHandler === 'function' && escapeHandler()) {
      dismissed = true;
    }
    if (dismissed) say('Dismissed.');
    return dismissed;
  }

  const refresh = el('button', { type: 'button', disabled: true, on: { click: async () => {
    if (!args) return;
    const callArgs = { ...args };
    refresh.disabled = true;
    say('Reading the result again…');
    try {
      show(await bridge.request('tools/call', { name: 'osi_open_gui', arguments: callArgs }), true);
    } catch (error) { say(error.message); }
    syncRefreshButton();
  } } }, 'Refresh');

  const copySummary = el('button', { type: 'button', disabled: true, on: { click: async () => {
    if (!payload && !currentWidget) return;
    const text = JSON.stringify(buildSanitizedSummary(payload, view, currentWidget, summaryGetter), null, 2);
    summaryPreview.textContent = text;
    summaryPreview.style.display = 'block';
    let copied = false;
    try {
      if (typeof navigator === 'object' && navigator && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch {
      copied = false;
    }
    say(copied ? 'Copied sanitized summary JSON.' : 'Sanitized summary JSON ready to copy.');
  } } }, 'Copy JSON');

  const open = el('button', { type: 'button', class: 'primary', disabled: true, on: { click: async () => {
    const url = safeDeepLink(payload && payload.uri, view.app, payload && payload.app);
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
    setSummary(fn) { summaryGetter = fn; },
    onEscape(fn) { escapeHandler = fn; },
    dismissOverlays,
  };

  /** Clear the page of the last result, with its drawing and its shortcut keys. */
  function empty(message) {
    redraw = () => {};
    summaryGetter = null;
    escapeHandler = null;
    document.onkeydown = null;
    summaryPreview.style.display = 'none';
    summaryPreview.textContent = '';
    body.replaceChildren(el('div', { class: 'empty' }, message));
  }

  function show(result, fromRefresh = false) {
    const read = readPayload(result, views);
    view = read.view || spec;
    title.textContent = view.title;
    open.textContent = view.openLabel;
    link.textContent = '';
    summaryPreview.style.display = 'none';
    summaryPreview.textContent = '';
    say('');

    if (!fromRefresh) {
      if (!inputFresh) {
        args = null;
      } else if (args && isObject(read.body) && typeof read.body.app === 'string' && args.app !== read.body.app) {
        args = null;
      }
      inputFresh = false;
    }
    syncRefreshButton();

    // A page for every studio also opens for studios without a view here. Their link still works.
    payload = read.error ? (spec.views && read.body) || null : read.body;
    currentWidget = read.error ? null : read.widget;
    open.disabled = !payload || safeDeepLink(payload.uri, view.app, payload.app) === null;
    copySummary.disabled = !payload && !currentWidget;

    if (read.error) { empty(payload ? spec.emptyText : read.error); return; }
    const { widget } = read;
    const messages = {
      too_large: 'This result is too large to preview here. Open it in Desktop Studio.',
      invalid: 'Some values in this result are malformed, so no numbers are shown.',
      unsupported: view.unsupportedText,
    };
    if (widget.status !== 'ready' || !isObject(widget.data)) {
      empty((Object.hasOwn(messages, widget.status) && messages[widget.status]) || view.emptyText);
      const simNodes = simulated(widget);
      if (simNodes.length) body.prepend(...simNodes);
      if (isObject(widget.metrics)) body.append(metricsTable(widget.metrics));
      return;
    }
    empty('');
    const nodes = view.view({
      ...widget,
      umPerPx: readCalibration(widget.calibration),
      runId: typeof payload.runId === 'string' ? payload.runId : null,
    }, tools);
    if (!nodes) {
      empty(messages.invalid);
      const simNodes = simulated(widget);
      if (simNodes.length) body.prepend(...simNodes);
      return;
    }
    body.replaceChildren(...simulated(widget), ...nodes);
    redraw();
  }

  const bridge = createBridge({
    name: spec.name,
    onToolInput: (value) => {
      args = cleanToolArgs(value);
      inputFresh = args !== null;
      syncRefreshButton();
    },
    onToolResult: (params) => show(params, false),
    onToolCancelled: () => {
      args = null;
      inputFresh = false;
      currentWidget = null;
      payload = null;
      copySummary.disabled = true;
      syncRefreshButton();
      empty('The request was cancelled.');
    },
    onContext: () => redraw(),
  });

  root.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && dismissOverlays()) {
      event.preventDefault();
    }
  });

  root.replaceChildren(
    el('header', { class: 'head' }, title, el('div', { class: 'row' }, refresh, copySummary, open)),
    body,
    el('footer', { class: 'foot small muted' }, status, link, summaryPreview,
      el('p', null, 'Research use only. This view gets no image pixels and shows no file names.')),
  );
  empty('Waiting for a result.');
  window.addEventListener('resize', () => redraw());
  bridge.connect().then(() => { if (!payload) say('Connected.'); }, (error) => say(error.message));
}

function simulated(widget) {
  if (widget.simulated === false) return [];
  if (widget.simulated === true) {
    return [el('p', { class: 'notice' }, 'SIMULATED: a stub made up these numbers without analyzing any data. Do not use them.')];
  }
  return [el('p', { class: 'notice' }, 'SIMULATED: this result did not attest non-stub execution. Treat these numbers as unverified.')];
}

function metricsTable(metrics) {
  const rows = Object.entries(metrics).filter(([, v]) => num(v) !== null);
  return rows.length === 0 ? '' : el('section', null, el('h2', null, 'Run metrics'), el('table', null, el('tbody', null,
    rows.map(([k, v]) => el('tr', null, el('th', { scope: 'row' }, k), el('td', null, fmt(v, 4)))))));
}
