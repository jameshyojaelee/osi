// Stand-in for FlowCyto: CD45+ parent gate, F4-80+ child gate, one row per FCS file.
import fs from 'node:fs';

function readFcs(file) {
  const raw = fs.readFileSync(file);
  const offset = (at) => Number(raw.toString('latin1', at, at + 8));
  const text = raw.toString('latin1', offset(10), offset(18) + 1);
  const words = text.slice(1, -1).split(text[0]);
  const key = {};
  for (let i = 0; i < words.length; i += 2) key[words[i]] = words[i + 1];
  const width = Number(key.$PAR);
  const names = Array.from({ length: width }, (_, i) => key[`$P${i + 1}N`]);
  const start = Number(key.$BEGINDATA);
  return Array.from({ length: Number(key.$TOT) }, (_, event) =>
    Object.fromEntries(names.map((name, i) => [name, raw.readFloatLE(start + 4 * (event * width + i))])));
}

export const tools = {
  analyze_study({ sampleIds }, ctx) {
    const rows = sampleIds.map((id) => {
      const events = readFcs(ctx.host.resolveWorkspacePath(id));
      const parent = events.filter((e) => e.CD45 > 1000);
      const child = parent.filter((e) => e['F4-80'] > 500).length;
      // 0 / 0 is not an estimate of anything.
      return [events.length, parent.length, child, parent.length ? (100 * child) / parent.length : null];
    });
    const empty = rows.filter((row) => row[1] === 0).length;
    return {
      metrics: { count_requested: sampleIds.length, count_processed: rows.length, non_estimable: empty },
      rows,
      qc: empty ? 'flagged' : 'pass',
    };
  },
};
