// A minimal page and MCP Apps host for tests. It runs the script of a shipped widget page unchanged.
import fs from 'node:fs';
import vm from 'node:vm';

export const HOST_ORIGIN = 'https://mcp-host.local';
export const pageUrl = (name) => new URL(`../widgets/${name}.html`, import.meta.url);
export const readPage = (name) => fs.readFileSync(pageUrl(name), 'utf8');
export const inlineScript = (html) => /<script>\n([\s\S]*)\n<\/script>/.exec(html)[1];

class Text {
  constructor(text) { this.text = String(text); }
  get textContent() { return this.text; }
}

class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.childNodes = [];
    this.attributes = new Map();
    this.listeners = {};
    this.style = { setProperty: (k, v) => { this.style[k] = v; } };
    this.isConnected = true;
    this.clientWidth = 600;
    this.value = '';
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) { this.childNodes = [new Text(v)]; }
  set innerHTML(_) { throw new Error('innerHTML must not be used'); }
  get disabled() { return this.attributes.has('disabled'); }
  set disabled(v) { if (v) this.attributes.set('disabled', ''); else this.attributes.delete('disabled'); }
  setAttribute(k, v) { this.attributes.set(k, String(v)); if (k === 'value') this.value = String(v); }
  getAttribute(k) { return this.attributes.get(k) ?? null; }
  removeAttribute(k) { this.attributes.delete(k); }
  append(...nodes) { this.childNodes.push(...nodes.map((n) => (typeof n === 'string' ? new Text(n) : n))); }
  prepend(...nodes) { this.childNodes.unshift(...nodes.map((n) => (typeof n === 'string' ? new Text(n) : n))); }
  replaceChildren(...nodes) { this.childNodes = []; this.append(...nodes); }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  dispatch(type, event = {}) {
    if (this.disabled) return;
    for (const fn of this.listeners[type] || []) fn({ target: this, preventDefault() {}, ...event });
  }
  click() { this.dispatch('click'); }
  focus() {}
  getBoundingClientRect() { return { left: 0, top: 0, width: 600, height: 400 }; }
  getContext() { return new Proxy({}, { get: (t, k) => t[k] ?? (() => {}), set: (t, k, v) => { t[k] = v; return true; } }); }
  all() { return this.childNodes.flatMap((c) => (c instanceof Element ? [c, ...c.all()] : [])); }
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

/** Load a widget and answer its handshake. `answers` maps a request method to a reply function. */
export async function openWidget(name, {
  answers = {},
  capabilities = { openLinks: {}, serverTools: {} },
  origin = HOST_ORIGIN,
  autoInitialize = true,
} = {}) {
  const sent = [];
  const sentOrigins = [];
  const listeners = [];
  let clipboardText = '';
  const root = new Element('main');
  const document = {
    documentElement: new Element('html'), getElementById: (id) => (id === 'app' ? root : null),
    createElement: (tag) => new Element(tag), createTextNode: (text) => new Text(text), onkeydown: null,
  };
  const deliver = (data, source = parent, evOrigin = origin) => listeners.forEach((fn) => fn({ source, origin: evOrigin, data }));
  const reply = {
    'ui/initialize': () => ({ protocolVersion: '2026-01-26', hostInfo: { name: 'test', version: '1' }, hostCapabilities: capabilities, hostContext: { theme: 'dark' } }),
    'ui/open-link': () => ({}), 'ui/update-model-context': () => ({}), ...answers,
  };
  const parent = {
    postMessage(message, targetOrigin = '*') {
      // A real postMessage copies the data, so nothing that cannot be cloned may be sent.
      const copy = structuredClone(message);
      sent.push(copy);
      sentOrigins.push(targetOrigin);
      if (copy.method && copy.id !== undefined) {
        if (copy.method === 'ui/initialize' && !autoInitialize) return;
        setImmediate(() => {
          const answer = reply[copy.method] ? reply[copy.method](copy.params) : undefined;
          deliver(answer === undefined ? { jsonrpc: '2.0', id: copy.id, error: { code: -32000, message: 'no' } } : { jsonrpc: '2.0', id: copy.id, result: answer });
        });
      }
    },
  };
  const window = { parent, devicePixelRatio: 2, addEventListener: (type, fn) => { if (type === 'message') listeners.push(fn); } };
  const navigator = { clipboard: { writeText: async (text) => { clipboardText = String(text); } } };
  const denied = (what) => () => { throw new Error(`${what} must not be used`); };
  const context = vm.createContext({
    window, document, navigator,
    setTimeout: () => 0, clearTimeout: () => {},
    fetch: denied('fetch'), XMLHttpRequest: denied('XMLHttpRequest'), WebSocket: denied('WebSocket'),
  });
  vm.runInContext(inlineScript(readPage(name)), context, { filename: `${name}.html` });
  await settle();
  await settle();

  const page = {
    root, sent, sentOrigins, document, deliver, settle, logic: context.osiWidgetLogic,
    clipboard: () => clipboardText,
    text: () => root.textContent,
    find: (tag, text) => root.all().filter((n) => n.tagName === tag.toUpperCase() && (text === undefined || n.textContent.startsWith(text) || n.getAttribute('aria-label') === text)),
    async press(text) { const [b] = page.find('button', text); if (!b) throw new Error(`No button ${text}`); b.click(); await settle(); await settle(); },
    key: (key) => document.onkeydown({ key, target: root, preventDefault() {} }),
    last: (method) => sent.filter((m) => m.method === method).at(-1),
    show(uri, app, data, extra = {}) {
      const { calibration = { status: 'measured', umPerPx: 0.5 }, status = 'ready', simulated = false, widget = {}, meta, ...rest } = extra;
      deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { content: [], _meta: meta, structuredContent: {
        app, runId: 'run-1', uri: `openscienceinfra://open/${app}?studio=${app}&inputId=in_1`,
        widget: { uri, schema: 'osi.widget/1', status, simulated, calibration, data, ...widget }, ...rest } } });
    },
  };
  return page;
}
