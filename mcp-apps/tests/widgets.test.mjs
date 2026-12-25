import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { cytocount_analyze_slide } from '../../packs/cytocount/adapter.mjs';
import { CSP, WIDGETS, buildWidget, cspForScript, scriptCspHash } from '../build.mjs';
import { HOST_ORIGIN, inlineScript, openWidget, readPage } from './host.mjs';

const NAMES = Object.keys(WIDGETS);
const ROUTER = 'studio-viewer';
const URI = {
  histology: 'ui://pixelogy/histology-inspector', sheet: 'ui://pixelogy/batch-contact-sheet', slide: 'ui://cytocount/slide-reviewer',
  gating: 'ui://cytocount/fl-gating-studio', curve: 'ui://sigcurve/curve-inspector',
};
const EVIL = '<img src=x onerror=alert(1)>';
const near = (actual, expected, eps = 1e-9) => assert.ok(Math.abs(actual - expected) <= eps * Math.max(1, Math.abs(expected)), `${actual} is not ${expected}`);
const plain = (v) => JSON.parse(JSON.stringify(v));

const SAMPLES = {
  'histology-inspector': [URI.histology, 'pixelogy', { compartment: 'nuclear', width: 100, height: 100, cells: [[1, 1, 0.05], [2, 2, 0.1], [3, 3, 0.3], [4, 4, 0.6]] }],
  'batch-contact-sheet': [URI.sheet, 'pixelogy', { items: [{ id: 'a', qc: [], calibration: null, metrics: { cell_count: 3 } }] }],
  'slide-reviewer': [URI.slide, 'cytocount', { width: 100, height: 100, viabilityAvailable: true, chamberDepthMm: 0.1, markers: [[10, 10, 1], [50, 50, 0]] }],
  'fl-gating-studio': [URI.gating, 'cytocount', { events: [[1, 5], [9, 5], [9, 1], [1, 1]], channels: ['GFP', 'RFP'], thresholds: [5, 5] }],
  'curve-inspector': [URI.curve, 'sigcurve', { model: '4pl', xScale: 'log10', params: { bottom: 0, top: 100, logEC50: -7, hillSlope: 1 }, points: [[-9, 1], [-8, 9], [-7, 50], [-6, 92], [-5, 99], [-4, 60]] }],
};

// ---- Shipped pages ----

for (const name of NAMES) {
  const html = readPage(name);
  const script = inlineScript(html);

  test(`${name}: page matches its sources`, () => {
    assert.equal(html, buildWidget(name), 'Run: node mcp-apps/build.mjs');
  });

  test(`${name}: strict CSP comes before any style or script`, () => {
    const metas = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/g);
    assert.equal(metas.length, 1);
    const expectedCsp = cspForScript(script);
    assert.ok(metas[0].includes(expectedCsp));
    assert.ok(expectedCsp.startsWith(CSP));
    assert.ok(expectedCsp.includes(`script-src '${scriptCspHash(script)}';`));
    assert.ok(!/script-src[^;]*unsafe-inline/i.test(expectedCsp));
    assert.ok(/connect-src 'none'/.test(expectedCsp) && /object-src 'none'/.test(expectedCsp) && /frame-src 'none'/.test(expectedCsp) && /worker-src 'none'/.test(expectedCsp));
    assert.ok(!/unsafe-eval|\*|https?:/.test(expectedCsp));
    assert.ok(html.indexOf(metas[0]) < html.indexOf('<style>') && html.indexOf(metas[0]) < html.indexOf('<script>'));
  });

  test(`${name}: no external address, request API or loaded file`, () => {
    assert.deepEqual(html.match(/\b(?:https?|wss?|ftp):\/\/|["'(]\/\/[a-z]/gi), null);
    assert.ok(!/<(?:link|iframe|img|object|embed|base|form)\b|\bsrc\s*=|@import|\bimport\s*\(/i.test(html));
    assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|window\.open/.test(script));
    assert.ok(!/url\(/i.test(/<style>([\s\S]*)<\/style>/.exec(html)[1]));
    assert.deepEqual([...new Set(html.match(/\b[a-z]+:\/\/[a-z]+/g))].filter((u) => !/^(ui|openscienceinfra):/.test(u)), []);
  });

  test(`${name}: no HTML parsing or code evaluation`, () => {
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|createContextualFragment|srcdoc|setHTML/.test(script));
    assert.ok(!/\beval\s*\(|new Function|localStorage|sessionStorage|document\.cookie/.test(script));
    assert.equal(html.match(/<script/g).length, 1);
    assert.ok(!/<[a-z][^>]*\son[a-z]+=/i.test(html));
  });
}

// The studio viewer has to behave like each page that it stands in for.
const PAGES = NAMES.flatMap((name) => (name === ROUTER ? Object.keys(SAMPLES) : [name]).map((kind) => [name, kind]));

for (const [name, kind] of PAGES) {
  const label = name === kind ? name : `${name} as ${kind}`;

  test(`${label}: handshake, teardown, Refresh and the desktop link follow the protocol`, async () => {
    const [uri, app, data] = SAMPLES[kind];
    const page = await openWidget(name);
    const init = page.sent[0];
    assert.equal(init.method, 'ui/initialize');
    assert.equal(init.params.protocolVersion, '2026-01-26');
    assert.equal(typeof init.params.appInfo.name, 'string');
    assert.equal(typeof init.params.appCapabilities, 'object');
    assert.deepEqual(page.sent[1], { jsonrpc: '2.0', method: 'ui/notifications/initialized', params: {} });
    assert.equal(page.document.documentElement.getAttribute('data-theme'), 'dark');

    page.deliver({ jsonrpc: '2.0', id: 'bye', method: 'ui/resource-teardown', params: {} });
    assert.deepEqual(page.sent.at(-1), { jsonrpc: '2.0', id: 'bye', result: {} });

    const args = { app, target: 'Imaging/JaneDoe' };
    page.deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-input', params: { arguments: args } });
    page.show(uri, app, data);
    assert.ok(!page.text().includes('JaneDoe'));
    await page.press('Refresh');
    assert.deepEqual(page.last('tools/call').params, { name: 'osi_open_gui', arguments: args });

    await page.press('Open in');
    assert.deepEqual(page.last('ui/open-link').params, { url: `openscienceinfra://open/${app}?studio=${app}&inputId=in_1` });
  });

  test(`${label}: a host that refuses the link gets it as text`, async () => {
    const [uri, app, data] = SAMPLES[kind];
    for (const answer of [undefined, { isError: true }]) {
      const page = await openWidget(name, { answers: { 'ui/open-link': () => answer } });
      page.show(uri, app, data);
      await page.press('Open in');
      assert.ok(page.text().includes(`openscienceinfra://open/${app}?`));
    }
  });

  test(`${label}: ignores messages that are not from the host`, async () => {
    const [uri, app, data] = SAMPLES[kind];
    const page = await openWidget(name);
    const before = page.text();
    page.deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: { app, widget: { uri, schema: 'osi.widget/1', status: 'ready', data } } } }, {});
    page.deliver({ method: 'ui/notifications/tool-result', params: {} });
    page.deliver('text');
    assert.equal(page.text(), before);
  });

  test(`${label}: hostile strings stay text and hostile links are not opened`, async () => {
    const [uri, app, data] = SAMPLES[kind];
    const page = await openWidget(name);
    const poison = (v) => (typeof v === 'string' && v !== '4pl' ? EVIL : Array.isArray(v) ? v.map(poison) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k === 'cell_count' ? EVIL : k, poison(x)])) : v);
    page.show(uri, app, poison(data), { uri: 'javascript:alert(1)', runId: EVIL });
    assert.ok(page.root.all().every((n) => !['IMG', 'SCRIPT', 'A', 'IFRAME'].includes(n.tagName)));
    const open = page.find('button', 'Open in')[0];
    open.click();
    await page.settle();
    const link = page.last('ui/open-link');
    if (kind === 'batch-contact-sheet') assert.equal(link, undefined);
    else assert.equal(link.params.url, `openscienceinfra://open/${app}?studio=${app}`);
  });

  test(`${label}: shows no numbers for empty, refused or foreign results`, async () => {
    const [uri, app] = SAMPLES[kind];
    const page = await openWidget(name);
    for (const status of ['empty', 'invalid', 'too_large']) {
      page.show(uri, app, null, { status });
      assert.equal(page.find('canvas').length, 0);
      assert.match(page.text(), /Open it in|malformed/);
    }
    page.show('ui://other/view', app, {});
    assert.match(page.text(), /belongs to another view/);
    page.deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { isError: true, structuredContent: { code: 'STRICT_OFFLINE_BLOCKED' } } });
    assert.match(page.text(), /STRICT_OFFLINE_BLOCKED/);
    assert.equal(page.find('button', 'Open in')[0].disabled, true);
  });
}

// ---- Studio viewer ----

const TITLES = Object.fromEntries(Object.keys(SAMPLES).map((kind) => [kind, WIDGETS[kind]]));
const heading = (page) => page.find('h1')[0].textContent;
const payloads = JSON.parse(fs.readFileSync(new URL('./fixtures/payloads.json', import.meta.url)));

test('studio viewer: finds the view by kind, by _meta or by uri', async () => {
  const page = await openWidget(ROUTER);
  assert.equal(heading(page), 'Studio viewer');
  for (const [kind, [uri, app, data]] of Object.entries(SAMPLES)) {
    for (const names of [{ widget: { uri: undefined, kind } }, { widget: { uri: undefined }, meta: { ui: { widgetKind: kind } } }, {}, { widget: { kind }, meta: { ui: { widgetKind: kind, resourceUri: uri } } }]) {
      page.show('ui://other/view', app, {});
      assert.equal(heading(page), 'Studio viewer');
      page.show(uri, app, data, names);
      assert.equal(heading(page), TITLES[kind]);
      assert.ok(!/another view|Open it in/.test(page.text()), kind);
    }
    // An envelope keeps its widget under `data`.
    page.show('ui://other/view', app, {});
    page.deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: { app, data: { widget: { kind, schema: 'osi.widget/1', status: 'ready', data } } } } });
    assert.equal(heading(page), TITLES[kind]);
  }
});

test('studio viewer: refuses unknown, contradictory and inherited view names', async () => {
  const page = await openWidget(ROUTER);
  const [uri, app, data] = SAMPLES['slide-reviewer'];
  const bad = ['__proto__', 'constructor', 'toString', '', 5, true, {}, ['slide-reviewer'], EVIL, ROUTER, 'ui://cytocount/slide-reviewer'].map((kind) => ({ widget: { uri: undefined, kind } }));
  bad.push({ widget: { kind: 'curve-inspector' } }, { meta: { ui: { widgetKind: 'curve-inspector' } } }, { widget: { uri: undefined } }, { widget: { schema: 'osi.widget/2' } },
    { widget: { uri: undefined, kind: 'slide-reviewer' }, meta: { ui: { widgetKind: 'curve-inspector' } } });
  for (const extra of bad) {
    page.show(uri, app, data);
    assert.equal(page.find('canvas').length, 1);
    page.show(uri, app, data, extra);
    assert.equal(page.find('canvas').length, 0, JSON.stringify(extra));
    assert.match(page.text(), /belongs to another view|has no data for this view/);
    assert.equal(page.find('button', 'Open in')[0].disabled, true);
    assert.ok(page.root.all().every((n) => n.tagName !== 'IMG'));
  }
});

test('studio viewer: a payload whose data fits another view shows no numbers', async () => {
  const page = await openWidget(ROUTER);
  for (const [kind, [uri, app]] of Object.entries(SAMPLES)) {
    for (const [other, [, , data]] of Object.entries(SAMPLES)) {
      if (other === kind) continue;
      page.show(uri, app, data);
      assert.match(page.text(), /malformed/, `${other} data as ${kind}`);
      assert.equal(page.find('canvas').length, 0);
    }
  }
});

test('studio viewer: a new result replaces the last view, its shortcuts and its link', async () => {
  const page = await openWidget(ROUTER);
  page.show(...SAMPLES['batch-contact-sheet']);
  assert.equal(typeof page.document.onkeydown, 'function');
  page.show(...SAMPLES['curve-inspector']);
  assert.equal(page.document.onkeydown, null);
  assert.ok(!page.text().includes('Accept (A)'));
  assert.equal(page.find('button', 'Open in')[0].textContent, 'Open in SigCurve');
  await page.press('Open in SigCurve');
  assert.match(page.last('ui/open-link').params.url, /^openscienceinfra:\/\/open\/sigcurve\?/);
  page.show(...SAMPLES['batch-contact-sheet']);
  page.deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-cancelled', params: {} });
  assert.equal(page.document.onkeydown, null);
});

test('studio viewer: a studio without a view gets a working desktop link', async () => {
  const uri = 'openscienceinfra://open/flowcyto?studio=flowcyto&inputId=in_1';
  const result = { jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: { app: 'flowcyto', uri } } };
  const page = await openWidget(ROUTER);
  page.deliver(result);
  assert.match(page.text(), /no interactive view for this result/);
  await page.press('Open in Desktop Studio');
  assert.equal(page.last('ui/open-link').params.url, uri);
  result.params.structuredContent.uri = 'https:' + '//evil.example';
  page.deliver(result);
  assert.equal(page.find('button', 'Open in')[0].disabled, true);

  const direct = await openWidget('slide-reviewer');
  direct.deliver(result);
  assert.match(direct.text(), /no data for this view/);
});

// ---- Payloads that osi-cli makes from real studio files ----

for (const [name, { app, widget }] of Object.entries(payloads)) {
  test(`payload ${name}: the studio viewer shows what the direct page shows`, async () => {
    const pages = [await openWidget(ROUTER), await openWidget(widget.kind)];
    for (const page of pages) {
      page.show(widget.uri, app, widget.data, { widget });
      assert.equal(heading(page), TITLES[widget.kind]);
      assert.ok(!/malformed|Open it in|undefined|NaN|\[object/.test(page.text()), page.text());
      assert.equal(page.text().includes('UNCALIBRATED'), widget.calibration.status !== 'measured' && widget.kind !== 'curve-inspector');
      assert.equal(page.text().includes('SIMULATED'), widget.simulated);
    }
    assert.equal(pages[0].text(), pages[1].text());
  });
}

test('payload curves: the drawn curve has the residuals that SigCurve saved', async () => {
  const page = await openWidget('curve-inspector');
  const curves = Object.values(payloads).filter((p) => p.widget.kind === 'curve-inspector');
  assert.equal(curves.length, 4);
  for (const { widget: { data } } of curves) {
    const x = (v) => (data.xScale === 'linear' ? Math.log10(v) : v);
    data.residuals.forEach((r, i) => { if (r !== null) near(data.points[i][1] - page.logic.evaluateCurve(data.model, data.params, x(data.points[i][0])), r, 1e-9); });
    page.show(URI.curve, 'sigcurve', data);
    assert.ok(!page.text().includes('differ from the residuals'));
    page.show(URI.curve, 'sigcurve', { ...data, params: { ...data.params, hillSlope: -data.params.hillSlope } });
    assert.ok(page.text().includes('differ from the residuals'));
  }
});

test('payload curve: statistics agree with the saved fit, and the excluded point is marked', async () => {
  const saved = JSON.parse(fs.readFileSync(new URL('./fixtures/fits.sigcurve.json', import.meta.url))).computedSnapshot.results.a1.fits[0];
  const { data } = payloads['curve-log-agonist'].widget;
  const page = await openWidget(ROUTER);
  const { residualStats } = page.logic.views['curve-inspector'];
  const s = residualStats(data.model, data.params, data.points, new Set([17]), data.freeParameters);
  assert.equal(s.n, saved.nPoints);
  near(s.syx, saved.syx, 1e-9);
  near(s.rSquared, saved.rSquared, 1e-9);
  page.show(URI.curve, 'sigcurve', data);
  assert.match(page.text(), /Points used17/);
  assert.equal(page.find('button', 'Include point 18').length, 1);
  assert.match(page.text(), /log10 concentration \(M\)Response \(%\)/);
});

// ---- Slide reviewer ----

test('slide: Poisson CV, 95% CI, viability and concentration match hand calculation', async () => {
  const { logic } = await openWidget('slide-reviewer');
  const markers = Array.from({ length: 100 }, (_, i) => [i, i, i < 80 ? 1 : 0]);
  // 1000 x 1000 px at 1 µm is 1 mm²; at 0.1 mm deep that is 0.1 µL, so one cell is 10,000 per mL.
  const s = logic.summarizeSlide({ markers, width: 1000, height: 1000, umPerPx: 1, depthMm: 0.1, dilution: 2, viabilityAvailable: true });
  near(s.cvPercent, 10);
  near(s.viabilityPercent, 80);
  near(s.countCi[0], 80.4);
  near(s.countCi[1], 119.6);
  near(s.perMl, 100 * 10000 * 2);
  near(s.livePerMl, 80 * 10000 * 2);
  near(s.perMlCi[0], 80.4 * 20000);
  near(s.viabilityCi[0], 71.1170, 1e-5); // Wilson, 80 of 100
  near(s.viabilityCi[1], 86.6633, 1e-5);
});

test('slide: agrees with the CytoCount pack adapter', async () => {
  const { logic } = await openWidget('slide-reviewer');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osi-widget-'));
  try {
    fs.writeFileSync(path.join(tmp, 's.png'), 'slide');
    const r = await cytocount_analyze_slide({ image_path: 's.png', px_per_um: 1.1481, viability_available: true, chamber_depth_mm: 0.1, dilution_factor: 2 }, { workspaceRoot: tmp });
    const markers = Array.from({ length: r.total_cells }, (_, i) => [i, i, i < r.viable_cells ? 1 : 0]);
    const s = logic.summarizeSlide({ markers, width: r.image.width, height: r.image.height, umPerPx: r.calibration.umPerPx, depthMm: 0.1, dilution: 2, viabilityAvailable: true });
    assert.equal(Math.round(s.perMl), r.total_cells_per_ml);
    near(s.viabilityPercent, r.viability_percent, 1e-4);
    near(s.viabilityCi[0], r.viability_ci95.lowerPct, 1e-4);
    near(s.viabilityCi[1], r.viability_ci95.upperPct, 1e-4);
  } finally { fs.rmSync(tmp, { recursive: true }); }
});

test('slide: missing scale, stain or cells give null, never zero or one', async () => {
  const { logic } = await openWidget('slide-reviewer');
  const base = { markers: [[1, 1, 1]], width: 10, height: 10, umPerPx: null, depthMm: 0.1, dilution: 1, viabilityAvailable: true };
  const uncalibrated = logic.summarizeSlide(base);
  assert.deepEqual([uncalibrated.perMl, uncalibrated.livePerMl, uncalibrated.perMlCi, uncalibrated.areaMm2], [null, null, null, null]);
  assert.equal(uncalibrated.viabilityPercent, 100);
  assert.equal(logic.summarizeSlide({ ...base, umPerPx: 1, depthMm: null }).perMl, null);
  const unstained = logic.summarizeSlide({ ...base, viabilityAvailable: false });
  assert.deepEqual([unstained.live, unstained.dead, unstained.viabilityPercent, unstained.viabilityCi], [null, null, null, null]);
  const none = logic.summarizeSlide({ ...base, markers: [], umPerPx: 1 });
  assert.equal(none.cvPercent, null);
  assert.equal(none.perMl, 0);
  near(none.countCi[1], 3.6888794541139363);
});

test('slide: clicks add, toggle and delete markers, and undo restores them', async () => {
  const page = await openWidget('slide-reviewer');
  page.show(...SAMPLES['slide-reviewer']);
  assert.match(page.text(), /1 live, 1 dead/);
  const canvas = page.find('canvas')[0]; // 600 CSS px for 100 image px
  canvas.dispatch('click', { clientX: 60, clientY: 60 });
  assert.match(page.text(), /0 live, 2 dead/);
  await page.press('Add live');
  canvas.dispatch('click', { clientX: 300, clientY: 60 });
  assert.match(page.text(), /1 live, 2 dead/);
  await page.press('Delete');
  canvas.dispatch('click', { clientX: 300, clientY: 300 });
  assert.match(page.text(), /1 live, 1 dead/);
  await page.press('Undo');
  assert.match(page.text(), /1 live, 2 dead/);
  await page.press('Send reviewed count');
  const review = page.last('ui/update-model-context').params.structuredContent;
  assert.deepEqual([review.schema, review.original, review.total, review.live, review.dead], ['osi.count-review/1', 2, 3, 1, 2]);
});

test('slide: warns UNCALIBRATED and hides concentration', async () => {
  const page = await openWidget('slide-reviewer');
  for (const calibration of [null, { status: 'refused', umPerPx: null }, { status: 'bound', umPerPx: 1 }, { status: 'measured', umPerPx: 0 }]) {
    page.show(...SAMPLES['slide-reviewer'], { calibration });
    assert.match(page.text(), /UNCALIBRATED: this image has no measured scale/);
    assert.match(page.text(), /Cells per mL, whole image arean\/aneeds um_per_px/);
  }
  page.show(...SAMPLES['slide-reviewer']);
  assert.ok(!page.text().includes('UNCALIBRATED'));
});

test('slide: saved totals give the same statistics as markers, without a canvas', async () => {
  const page = await openWidget('slide-reviewer');
  const size = { width: 100, height: 100, chamberDepthMm: 0.1, viabilityAvailable: true };
  const markers = Array.from({ length: 10 }, (_, i) => [i, i, i < 8 ? 1 : 0]);
  const tiles = () => page.find('div').filter((n) => n.getAttribute('class') === 'tile').map((n) => n.textContent);
  page.show(URI.slide, 'cytocount', { ...size, markers });
  const drawn = tiles();
  page.show(URI.slide, 'cytocount', { ...size, markers: null, rowsOmitted: 'too_many', counts: { total: 10, live: 8, dead: 2 } });
  assert.deepEqual(tiles(), drawn);
  assert.equal(page.find('canvas').length, 0);
  assert.match(page.text(), /too many cells to show one by one/);
  for (const counts of [{ total: 1, live: 2 }, { total: -1, live: 0 }, { total: 1.5, live: 1 }, { total: '9', live: 1 }, {}]) {
    page.show(URI.slide, 'cytocount', { ...size, markers: null, counts });
    assert.match(page.text(), /malformed/);
  }
});

// ---- Fluorescence gating ----

test('gating: compensation inverts raw = M · true, with M[target][source]', async () => {
  const { logic } = await openWidget('fl-gating-studio');
  const m = [[1, 0.05, 0], [0.2, 1, 0.1], [0, 0.03, 1]];
  const truth = [[100, 0, 5], [0, 50, 20]];
  const raw = truth.map((t) => m.map((row) => row.reduce((s, v, j) => s + v * t[j], 0)));
  logic.compensate(raw, m).forEach((e, i) => e.forEach((v, j) => near(v, truth[i][j], 1e-9)));
  assert.equal(logic.invertMatrix([[1, 1], [1, 1]]), null);
  assert.equal(logic.compensate(raw, [[1, 0, 0], [0, 1, 0], [0, 0, 1]]), raw);
});

test('gating: a cell on the gate is positive, and co-expression counts supersets', async () => {
  const { logic } = await openWidget('fl-gating-studio');
  const r = plain(logic.gateEvents([[5, 5, 5], [5, 5, 0], [5, 0, 0], [0, 0, 0]], [5, 5, 5]));
  assert.deepEqual(r.channels.map((c) => c.count), [3, 2, 1]);
  assert.deepEqual(r.channels.map((c) => c.percent), [75, 50, 25]);
  assert.deepEqual(r.coexpression.map((c) => [c.members, c.count]), [[[0, 1], 2], [[0, 2], 1], [[1, 2], 1], [[0, 1, 2], 1]]);
  assert.equal(r.negative.count, 1);
  assert.equal(logic.gateEvents([], [1]).channels[0].percent, null);
});

test('gating: 32 bins hold every cell', async () => {
  const { logic } = await openWidget('fl-gating-studio');
  const h = logic.histogram32([...Array.from({ length: 500 }, (_, i) => i / 10), 1e6, -4], 10);
  assert.equal(h.counts.length, 32);
  assert.equal(h.counts.reduce((a, b) => a + b, 0), 502);
  const g = logic.gateHistogram({ min: 0, max: 32, counts: new Array(32).fill(1) }, 8.2);
  assert.deepEqual([g.gate, g.count, g.percent], [8, 24, 75]);
});

test('gating: sliders recompute percent positive and co-expression live', async () => {
  const page = await openWidget('fl-gating-studio');
  page.show(...SAMPLES['fl-gating-studio']);
  const row = (label) => page.find('tr').find((r) => r.textContent.startsWith(label)).textContent;
  assert.equal(row('GFP+2'), 'GFP+250%');
  assert.equal(row('GFP+ RFP+'), 'GFP+ RFP+125%');
  const gate = page.find('input', 'GFP gate')[0];
  gate.value = '0.5';
  gate.dispatch('input');
  assert.equal(row('GFP+4'), 'GFP+4100%');
  assert.equal(row('GFP+ RFP+'), 'GFP+ RFP+250%');
  // Half of GFP leaks into RFP: the cell at (9, 5) has only 0.5 of real RFP.
  const spill = page.find('input', 'GFP into RFP')[0];
  spill.value = '0.5';
  spill.dispatch('input');
  assert.equal(row('RFP+0'), 'RFP+00%');
});

test('gating: without per-cell values there is no spillover or co-expression', async () => {
  const page = await openWidget('fl-gating-studio');
  const h = { min: 0, max: 32, counts: new Array(32).fill(1) };
  page.show(URI.gating, 'cytocount', { histograms: [h, h], channels: ['GFP', 'RFP'], thresholds: [16, 8] });
  assert.match(page.text(), /need per-cell values/);
  assert.equal(page.find('input').length, 2);
  assert.ok(!page.text().includes('GFP+ RFP+'));
  await page.press('Send gates');
  const review = page.last('ui/update-model-context').params.structuredContent;
  assert.deepEqual([review.percentPositive, review.spillover], [[50, 75], null]);
});

// ---- Curve inspector ----

test('curve: 4PL and 5PL follow the SigCurve equations', async () => {
  const { logic } = await openWidget('curve-inspector');
  const p = { bottom: 10, top: 90, logEC50: -7, hillSlope: 1.3 };
  for (const x of [-9, -7.4, -7, -6.1, -4]) near(logic.evaluateCurve('4pl', p, x), 10 + 80 / (1 + 10 ** ((-7 - x) * 1.3)));
  for (const s of [0.35, 1, 2.8]) {
    const q = { ...p, s };
    near(logic.evaluateCurve('5pl', q, -7), 50); // logEC50 is the exact half-maximal dose
    const xb = -7 + Math.log10(2 ** (1 / s) - 1) / 1.3;
    near(logic.evaluateCurve('5pl', q, -6.5), 10 + 80 / (1 + 10 ** ((xb + 6.5) * 1.3)) ** s);
  }
  near(logic.evaluateCurve('5pl', { ...p, s: 1 }, -6.2), logic.evaluateCurve('4pl', p, -6.2));
  assert.ok(Number.isNaN(logic.evaluateCurve('5pl', { ...p, s: 0 }, -7)));
});

test('curve: residual statistics count included points against an unchanged curve', async () => {
  const { logic } = await openWidget('curve-inspector');
  const p = { bottom: 0, top: 100, logEC50: 0, hillSlope: 1 };
  const xs = [-2, -1, 0, 1, 2, 3];
  const errors = [1, -2, 3, -1, 2, 30];
  const points = xs.map((x, i) => [x, 100 / (1 + 10 ** -x) + errors[i]]);
  const all = logic.residualStats('4pl', p, points, new Set());
  all.residuals.forEach((r, i) => near(r, errors[i], 1e-9));
  near(all.sse, 919);
  near(all.syx, Math.sqrt(919 / 2));
  const kept = logic.residualStats('4pl', p, points, new Set([5]));
  near(kept.sse, 19);
  near(kept.syx, Math.sqrt(19 / 1));
  assert.equal(kept.n, 5);
  near(kept.residuals[5], 30);
  assert.ok(kept.rSquared > all.rSquared);
  assert.equal(logic.residualStats('4pl', p, points, new Set([4, 5])).syx, null);
});

test('curve: excluding a point is a reversible preview that needs a reason to be proposed', async () => {
  const page = await openWidget('curve-inspector');
  page.show(...SAMPLES['curve-inspector']);
  assert.match(page.text(), /Points used6/);
  await page.press('Exclude point 6');
  assert.match(page.text(), /Points used5was 6/);
  assert.match(page.text(), /the curve is not refitted/);
  assert.equal(page.find('button', 'Propose changes')[0].disabled, true);
  const reason = page.find('select')[0];
  reason.value = 'pipetting_error';
  reason.dispatch('change');
  await page.press('Propose changes');
  assert.deepEqual(page.last('ui/update-model-context').params.structuredContent, {
    schema: 'osi.exclusion-proposal/1', runId: 'run-1', reason: 'pipetting_error', curveRefitted: false, changes: [{ point: 5, exclude: true }],
  });
  assert.equal(page.last('tools/call'), undefined);
  await page.press('Include point 6');
  assert.match(page.text(), /Points used6/);
});

test('curve: warnings of the saved fit are shown', async () => {
  const page = await openWidget('curve-inspector');
  const [uri, app, data] = SAMPLES['curve-inspector'];
  page.show(uri, app, data);
  assert.ok(!/did not converge|ambiguous|not in this file|Fit 1 of/.test(page.text()));
  page.show(uri, app, { ...data, converged: false, ambiguous: true, excludedNotListed: 2, fitIndex: 1, fitCount: 3, freeParameters: 3 });
  for (const text of ['did not converge', 'as ambiguous', '2 excluded point(s) are not in this file', 'Fit 1 of 3', 'with 3 free parameters']) assert.ok(page.text().includes(text), text);
});

test('curve: linear doses are converted, and a zero dose is reported, not dropped silently', async () => {
  const page = await openWidget('curve-inspector');
  const [uri, app, data] = SAMPLES['curve-inspector'];
  page.show(uri, app, { ...data, xScale: 'linear', points: [[0, 1], [1e-7, 50], [1e-6, 90]] });
  assert.match(page.text(), /1 point\(s\) with zero or negative concentration/);
  assert.match(page.text(), /-750/);
  page.show(uri, app, { ...data, xScale: null });
  assert.match(page.text(), /X scale was not stated/);
});

// ---- Histology ----

test('histology: tiers, H-score and density match hand calculation', async () => {
  const { logic } = await openWidget('histology-inspector');
  const cells = [0.05, 0.0999, 0.1, 0.29, 0.3, 0.6, 0.9, 0.61].map((od, i) => [i, i, od]);
  const s = plain(logic.scoreCells(cells, [0.1, 0.3, 0.6], { width: 1000, height: 1000, umPerPx: 0.5 }));
  assert.deepEqual(s.counts, [2, 2, 1, 3]);
  near(s.hScore, (100 * (2 + 2 + 9)) / 8);
  near(s.positivePercent, 75);
  near(s.cellsPerMm2, 32);
  assert.equal(logic.scoreCells(cells, [0.1, 0.3, 0.6], { width: 10, height: 10, umPerPx: null }).cellsPerMm2, null);
  assert.equal(logic.scoreCells([], [0.1, 0.3, 0.6], { width: 10, height: 10, umPerPx: 1 }).hScore, null);
  assert.deepEqual(plain(logic.moveThreshold([0.1, 0.3, 0.6], 1, 0.9)), [0.1, 0.6, 0.6]);
  assert.deepEqual(plain(logic.moveThreshold([0.1, 0.3, 0.6], 1, 0)), [0.1, 0.1, 0.6]);
});

test('histology: a slider moves cells between tiers, and a missing scale is stated', async () => {
  const page = await openWidget('histology-inspector');
  page.show(...SAMPLES['histology-inspector'], { calibration: { status: 'refused', umPerPx: null } });
  assert.match(page.text(), /UNCALIBRATED/);
  assert.match(page.text(), /H-score \(0 to 300\)150/);
  const slider = page.find('input', '1+ threshold')[0];
  slider.value = '0.2';
  slider.dispatch('input');
  assert.match(page.text(), /H-score \(0 to 300\)125/);
  assert.match(page.text(), /OD ≥ 0\.200/);
});

test('histology: membrane stains are refused, not tiered by optical density', async () => {
  const page = await openWidget('histology-inspector');
  const [uri, app, data] = SAMPLES['histology-inspector'];
  page.show(uri, app, null, { status: 'unsupported' });
  assert.match(page.text(), /HER2, PD-L1\) needs staining completeness/);
  page.show(uri, app, { ...data, compartment: 'membrane' });
  assert.ok(!page.text().includes('H-score'));
});

test('histology: saved tier counts are shown as they are, and a mismatch with the cells is stated', async () => {
  const page = await openWidget('histology-inspector');
  const [uri, app, data] = SAMPLES['histology-inspector'];
  page.show(uri, app, { ...data, cells: null, tierCounts: [7, 6, 0, 6], rowsOmitted: 'not_saved' });
  assert.match(page.text(), /H-score \(0 to 300\)126/);
  assert.match(page.text(), /does not name the stained marker/);
  assert.equal(page.find('input').length + page.find('canvas').length, 0);
  page.show(uri, app, { ...data, marker: 'ki67', tierCounts: [1, 1, 1, 1] });
  assert.ok(!/does not name|other thresholds/.test(page.text()));
  page.show(uri, app, { ...data, marker: 'ki67', tierCounts: [4, 0, 0, 0] });
  assert.match(page.text(), /saved an H-score of 0, with 4, 0, 0, 0 cells/);
  for (const tierCounts of [[1, 2, 3], [1, 2, 3, -1], ['1', 2, 3, 4], null]) {
    page.show(uri, app, { ...data, cells: null, tierCounts });
    assert.match(page.text(), /malformed/);
  }
});

// ---- Contact sheet ----

const SHEET = [
  ['p1', [], 10, 'vehicle'], ['p2', [], 11, 'vehicle'], ['p3', ['saturated'], 95, 'drugX'], ['p4', [], 12, 'drugX'], ['p5', [], 90, 'drugX'], ['p6', [], 11, 'vehicle'],
].map(([id, qc, cell_count, condition]) => ({ id, qc, calibration: 'refused', metrics: { cell_count }, condition }));

test('contact sheet: conditions stay out of the page and the review until the reviewer unblinds', async () => {
  const page = await openWidget('batch-contact-sheet');
  page.show(URI.sheet, 'pixelogy', { items: SHEET });
  const everything = () => page.text() + JSON.stringify(page.root.all().map((n) => [...n.attributes]));
  assert.ok(!/vehicle|drugX/.test(everything()));
  page.key('a');
  await page.press('Send review');
  let review = page.last('ui/update-model-context').params;
  assert.ok(!/vehicle|drugX/.test(JSON.stringify(review)));
  assert.equal(review.structuredContent.unblinded, false);

  await page.press('Show condition labels');
  assert.ok(!/vehicle|drugX/.test(everything()), 'one press must not unblind');
  await page.press('Confirm: unblind');
  assert.match(page.text(), /Condition: drugX/);
  page.key('f');
  await page.press('Send review');
  review = page.last('ui/update-model-context').params.structuredContent;
  assert.equal(review.unblinded, true);
  assert.deepEqual(review.actions.map((a) => [a.itemId, a.action, a.blinded]), [['p1', 'accept', true], ['p2', 'flag', false]]);
  assert.ok(!/vehicle|drugX/.test(JSON.stringify(review)));
});

test('contact sheet: X needs a reason before it excludes', async () => {
  const page = await openWidget('batch-contact-sheet');
  page.show(URI.sheet, 'pixelogy', { items: SHEET.map(({ condition, ...it }) => it) });
  assert.equal(page.find('button', 'Condition labels were not sent')[0].disabled, true);
  page.key('ArrowRight');
  page.key('x');
  const confirm = page.find('button', 'Exclude').find((b) => b.textContent === 'Exclude');
  confirm.click();
  assert.match(page.text(), /Choose a reason before excluding/);
  assert.match(page.text(), /0 of 6 reviewed/);
  const reason = page.find('select', 'Exclusion reason')[0];
  reason.value = 'other';
  confirm.click();
  assert.match(page.text(), /Describe the reason/);
  reason.value = 'debris';
  confirm.click();
  assert.match(page.text(), /1 of 6 reviewed/);
  await page.press('Send review');
  assert.deepEqual(page.last('ui/update-model-context').params.structuredContent, {
    schema: 'osi.review-actions/1', runId: 'run-1', unblinded: false, itemCount: 6,
    actions: [{ itemId: 'p2', action: 'exclude', reason: 'debris', note: null, blinded: true }],
  });
});

test('contact sheet: technical QC and value outliers are separate', async () => {
  const page = await openWidget('batch-contact-sheet');
  const items = page.logic.readItems(SHEET);
  assert.deepEqual([...page.logic.valueOutliers(items, 'cell_count')], ['p5'], 'p3 has a QC flag, so its value is not judged');
  assert.equal(page.logic.valueOutliers(items.slice(0, 3), 'cell_count').size, 0);
  page.show(URI.sheet, 'pixelogy', { items: SHEET });
  const cards = page.find('div').filter((n) => n.getAttribute('class') === 'card');
  assert.ok(cards[2].textContent.includes('QC: Saturated') && !cards[2].textContent.includes('Value outlier'));
  assert.ok(cards[4].textContent.includes('Value outlier') && !cards[4].textContent.includes('QC:'));
  assert.equal(page.logic.readItems([SHEET[0], SHEET[0]]), null);
});

// ---- Loop 6 Adversarial Security & Accessibility Regression Suite ----

test('security P0-1: pins event.origin on ui/initialize, rejects pre-init & cross-origin messages, and clears stale/extra Refresh args', async () => {
  // Pre-init notifications must be ignored until ui/initialize resolves
  const pre = await openWidget(ROUTER, { autoInitialize: false });
  const initMsg = pre.sent[0];
  assert.equal(initMsg.method, 'ui/initialize');
  assert.equal(pre.sentOrigins[0], '*');

  const [uri, app, data] = SAMPLES['slide-reviewer'];
  pre.deliver({ jsonrpc: '2.0', method: 'ui/notifications/tool-input', params: { arguments: { app, target: 'Runs/early' } } });
  pre.show(uri, app, data);
  assert.match(pre.text(), /Waiting for a result/);

  // Complete handshake from HOST_ORIGIN -> pins origin for all future traffic
  pre.deliver({
    jsonrpc: '2.0',
    id: initMsg.id,
    result: { protocolVersion: '2026-01-26', hostCapabilities: { openLinks: {}, serverTools: {} }, hostContext: { theme: 'dark' } },
  });
  await pre.settle();
  await pre.settle();
  assert.equal(pre.sent[1].method, 'ui/notifications/initialized');
  assert.equal(pre.sentOrigins[1], HOST_ORIGIN);

  // Cross-origin message from parent frame after navigation is rejected
  pre.deliver(
    { jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: { app, widget: { uri, schema: 'osi.widget/1', status: 'ready', simulated: false, data } } } },
    pre.sent[0] && undefined,
    'https://evil.example',
  );
  assert.match(pre.text(), /Waiting for a result/);

  // Valid origin tool-input strips extraBadKey; subsequent unsolicited tool-result for another view clears stale args
  pre.deliver({
    jsonrpc: '2.0',
    method: 'ui/notifications/tool-input',
    params: { arguments: { app: 'cytocount', target: 'Runs/old_slide.json', extraBadKey: 1 } },
  });
  pre.show(uri, app, data);
  await pre.press('Refresh');
  assert.deepEqual(pre.last('tools/call').params, {
    name: 'osi_open_gui',
    arguments: { app: 'cytocount', target: 'Runs/old_slide.json' },
  });
  assert.equal(pre.sentOrigins.at(-1), HOST_ORIGIN);

  // New sigcurve result WITHOUT tool-input must disable Refresh and clear stale cytocount args
  pre.show(...SAMPLES['curve-inspector']);
  assert.equal(pre.find('button', 'Refresh')[0].disabled, true);
});

test('security P0-2 & P2-1: CSS variable filter blocks image-set(), url(), and recursive var() while allowing safe colors/fonts', async () => {
  const page = await openWidget(ROUTER);
  page.deliver({
    jsonrpc: '2.0',
    method: 'ui/notifications/host-context-changed',
    params: {
      theme: 'light',
      styles: {
        variables: {
          '--color-background-primary': '#f8fafc',
          '--color-text-primary': 'rgb(15, 23, 42)',
          '--font-sans': '"Inter", system-ui, sans-serif',
          '--color-evil-imgset': 'image-set("https://evil.example/exfil.png" 1x)',
          '--color-evil-webkit': '-webkit-image-set("https://evil.example/exfil.png" 1x)',
          '--color-evil-var': 'var(--color-evil-var)',
          '--color-evil-url': 'url(data:image/gif;base64,R0lGODlhAQABAAAAACw=)',
        },
      },
    },
  });
  const htmlStyle = page.document.documentElement.style;
  assert.equal(htmlStyle['--color-background-primary'], '#f8fafc');
  assert.equal(htmlStyle['--color-text-primary'], 'rgb(15, 23, 42)');
  assert.equal(htmlStyle['--font-sans'], '"Inter", system-ui, sans-serif');
  assert.equal(htmlStyle['--color-evil-imgset'], undefined);
  assert.equal(htmlStyle['--color-evil-webkit'], undefined);
  assert.equal(htmlStyle['--color-evil-var'], undefined);
  assert.equal(htmlStyle['--color-evil-url'], undefined);
});

test('security P0-4: omitted/non-boolean simulated and too_large simulated payloads always show SIMULATED warning', async () => {
  const page = await openWidget(ROUTER);
  const [uri, app, data] = SAMPLES['slide-reviewer'];
  for (const sim of [undefined, 'true', 1, true]) {
    page.deliver({
      jsonrpc: '2.0',
      method: 'ui/notifications/tool-result',
      params: {
        structuredContent: {
          app,
          runId: 'run-1',
          widget: { uri, schema: 'osi.widget/1', status: 'ready', simulated: sim, calibration: { status: 'measured', umPerPx: 0.5 }, data },
        },
      },
    });
    assert.ok(page.text().includes('SIMULATED:'), `simulated=${String(sim)} missed notice`);
  }
  page.show(uri, app, null, { status: 'too_large', simulated: true, widget: { metrics: null } });
  assert.ok(page.text().includes('SIMULATED:'), 'too_large + simulated=true + metrics=null missed notice');
});

test('security P0-6 & P1-4: contact-sheet blocks Object.prototype id collision and fl-gating-studio blocks singular/ill-conditioned spillover', async () => {
  const sheetPage = await openWidget('batch-contact-sheet');
  sheetPage.show(URI.sheet, 'pixelogy', {
    items: [
      { id: 'toString', qc: [], calibration: 'refused', metrics: { cell_count: 10 } },
      { id: 'valueOf', qc: [], calibration: 'refused', metrics: { cell_count: 12 } },
    ],
  });
  assert.match(sheetPage.text(), /0 of 2 reviewed/);
  assert.equal(sheetPage.find('button', 'Send review')[0].disabled, true);
  sheetPage.key('Enter');
  assert.match(sheetPage.text(), /1 of 2 reviewed/);
  await sheetPage.press('Send review');
  const sentReview = sheetPage.last('ui/update-model-context').params.structuredContent;
  assert.equal(sentReview.actions.length, 1);
  assert.equal(sentReview.actions[0].itemId, 'toString');
  for (const badId of ['__proto__', 'constructor', 'prototype', 'bad id/1']) {
    assert.equal(sheetPage.logic.readItems([{ id: badId, qc: [], metrics: {} }]), null);
  }

  // Singular 3x3 (det=0) and ill-conditioned 2x2 (cond ~ 1999) spillover disable Send gates
  const gatePage = await openWidget('fl-gating-studio');
  assert.equal(gatePage.logic.invertMatrix([[1, 0.8, 0], [0.5, 1, 0.75], [0, 0.8, 1]]), null);
  assert.equal(gatePage.logic.invertMatrix([[1, 0.999], [0.999, 1]]), null);
  gatePage.show(URI.gating, 'cytocount', {
    events: [[10, 10, 10], [20, 5, 15], [5, 25, 8]],
    channels: ['GFP', 'RFP', 'APC'],
    thresholds: [8, 8, 8],
    spillover: [[1, 0.8, 0], [0.5, 1, 0.75], [0, 0.8, 1]],
  });
  assert.match(gatePage.text(), /cannot be inverted reliably/);
  assert.equal(gatePage.find('button', 'Send gates')[0].disabled, true);

  // Out-of-range supplied spillover is rejected as malformed instead of silently clamped
  gatePage.show(URI.gating, 'cytocount', {
    events: [[1, 5], [9, 5]],
    channels: ['GFP', 'RFP'],
    thresholds: [5, 5],
    spillover: [[1, 1.5], [-0.3, 1]],
  });
  assert.match(gatePage.text(), /malformed/);

  // events: null alongside valid histograms renders histograms cleanly
  const h = { min: 0, max: 32, counts: new Array(32).fill(1) };
  gatePage.show(URI.gating, 'cytocount', { events: null, histograms: [h], channels: ['GFP'], thresholds: [16] });
  assert.match(gatePage.text(), /From 32 bins/);
});

test('security P1-1..P1-5: cross-app deep link blocked, binary viability & explicit dilution required, extreme canvas capped, bad OD rejected', async () => {
  // P1-1: cross-app deep link on batch-contact-sheet & studio-viewer is blocked
  const viewer = await openWidget(ROUTER);
  viewer.show(URI.sheet, 'pixelogy', SAMPLES['batch-contact-sheet'][2], {
    uri: 'openscienceinfra://open/bondsmith?studio=other&evil=1',
  });
  assert.equal(viewer.find('button', 'Open in')[0].disabled, true);

  // P1-2: non-binary viability markers rejected; missing dilutionFactor withholds cells/mL
  const slide = await openWidget('slide-reviewer');
  slide.show(URI.slide, 'cytocount', { width: 100, height: 100, viabilityAvailable: true, chamberDepthMm: 0.1, markers: [[10, 10, 99], [20, 20, -5]] });
  assert.match(slide.text(), /malformed/);

  slide.show(URI.slide, 'cytocount', { width: 1000, height: 1000, viabilityAvailable: true, chamberDepthMm: 0.1, markers: [[10, 10, 1]] });
  assert.match(slide.text(), /Cells per mL, whole image arean\/aneeds dilution factor/);
  slide.show(URI.slide, 'cytocount', { width: 1000, height: 1000, viabilityAvailable: true, chamberDepthMm: 0.1, dilutionFactor: 2, markers: [[10, 10, 1]] });
  assert.ok(!slide.text().includes('needs dilution factor'));

  // P1-3: non-binary curve exclusion flag rejected; pointRefs forwarded in exclusion proposal
  const curve = await openWidget('curve-inspector');
  const [, , curveData] = SAMPLES['curve-inspector'];
  curve.show(URI.curve, 'sigcurve', { ...curveData, points: [[-9, 1, 2], [-8, 9, 0]] });
  assert.match(curve.text(), /malformed/);

  curve.show(URI.curve, 'sigcurve', {
    ...curveData,
    pointRefs: curveData.points.map((_, i) => [i, 0]),
  });
  await curve.press('Exclude point 3');
  const reason = curve.find('select')[0];
  reason.value = 'pipetting_error';
  reason.dispatch('change');
  await curve.press('Propose changes');
  assert.deepEqual(curve.last('ui/update-model-context').params.structuredContent.changes, [
    { point: 2, rowIndex: 2, subcolumnIndex: 0, exclude: true },
  ]);

  // P1-5: extreme aspect-ratio canvas capped and negative/huge OD rejected
  const hist = await openWidget('histology-inspector');
  hist.show(URI.histology, 'pixelogy', { compartment: 'nuclear', width: 1, height: 1e7, cells: [[0.5, 500, 0.2]] });
  const c = hist.find('canvas')[0];
  assert.ok(c.width * c.height <= 4_000_000, `canvas pixels=${c.width * c.height}`);
  hist.show(URI.histology, 'pixelogy', { compartment: 'nuclear', width: 100, height: 100, cells: [[10, 10, -0.1]] });
  assert.match(hist.text(), /malformed/);
  hist.show(URI.histology, 'pixelogy', { compartment: 'nuclear', width: 100, height: 100, cells: [[10, 10, 15]] });
  assert.match(hist.text(), /malformed/);
});

test('Loop 6 UX: keyboard Arrow/Enter/Escape navigation, CVD shapes, and sanitized Copy JSON summary export', async () => {
  const page = await openWidget(ROUTER);
  // Blinded contact sheet export must never leak blinded conditions or hostile runId
  page.show(URI.sheet, 'pixelogy', { items: SHEET }, { runId: EVIL });
  assert.ok(page.root.all().some((n) => n.getAttribute('data-shape') === 'diamond'));
  await page.press('Copy JSON');
  const exported = JSON.parse(page.clipboard());
  assert.equal(exported.schema, 'osi.widget-summary/1');
  assert.equal(exported.runId, null);
  assert.equal(exported.summary.itemCount, 6);
  assert.ok(!/vehicle|drugX|<img/.test(page.clipboard()));
  page.key('Escape');
  assert.ok(!page.text().includes('osi.widget-summary/1'));

  // Curve inspector canvas keyboard navigation: ArrowRight selects point 1, Enter toggles exclusion
  page.show(...SAMPLES['curve-inspector']);
  const curveCanvas = page.find('canvas')[0];
  curveCanvas.dispatch('keydown', { key: 'ArrowRight' });
  assert.match(page.text(), /Point 1 \(included\)/);
  curveCanvas.dispatch('keydown', { key: 'Enter' });
  assert.match(page.text(), /Points used5was 6/);
});
