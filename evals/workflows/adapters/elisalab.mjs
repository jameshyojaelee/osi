// ElisaLab, the app that WF5 adds. It reads concentrations off a curve that SigCurve fitted.
import fs from 'node:fs';

export const tools = {
  analyze({ inputPath }, ctx) {
    const read = (name) => fs.readFileSync(ctx.host.resolveWorkspacePath(name), 'utf8');
    const { plate, curve } = JSON.parse(read(inputPath));
    const wells = new Map();
    for (const line of read(plate).trim().split('\n').slice(1)) {
      const [sample, , absorbance] = line.split(',');
      wells.set(sample, [...(wells.get(sample) ?? []), Number(absorbance)]);
    }
    const rows = [...wells.values()].map((values) => {
      const y = values.reduce((a, b) => a + b, 0) / values.length;
      const ratio = (curve.top - curve.bottom) / (y - curve.bottom) - 1;
      // Outside the plateaus there is no concentration to report.
      return [ratio > 0 && Number.isFinite(ratio) ? 10 ** (curve.log10_ic50 - Math.log10(ratio) / curve.hill) : null];
    });
    const outside = rows.filter(([value]) => value === null).length;
    return { metrics: { samples: rows.length, outside_range: outside }, rows, qc: outside ? 'flagged' : 'pass' };
  },
};
