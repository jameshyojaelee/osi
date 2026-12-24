// Synthetic spatial engine: affine registration, region assignment and a signature score.
import fs from 'node:fs';

const read = (name, ctx) => fs.readFileSync(ctx.host.resolveWorkspacePath(name), 'utf8');
const table = (name, ctx) => read(name, ctx).trim().split('\n').slice(1).map((line) => line.split(','));

function solve3(m, v) {
  const det = (a) => a[0][0] * (a[1][1] * a[2][2] - a[1][2] * a[2][1])
    - a[0][1] * (a[1][0] * a[2][2] - a[1][2] * a[2][0])
    + a[0][2] * (a[1][0] * a[2][1] - a[1][1] * a[2][0]);
  return [0, 1, 2].map((k) => det(m.map((row, i) => row.map((x, j) => (j === k ? v[i] : x)))) / det(m));
}

function inside([x, y], polygon) {
  let odd = false;
  polygon.forEach(([ax, ay], i) => {
    const [bx, by] = polygon.at(i - 1);
    if (ay > y !== by > y && x < ((bx - ax) * (y - ay)) / (by - ay) + ax) odd = !odd;
  });
  return odd;
}

function unique(rows, what) {
  const map = new Map(rows.map(([id, ...values]) => [id, values.map(Number)]));
  if (map.size !== rows.length) throw new Error(`${what}: duplicate cell_id`);
  return map;
}

export const tools = {
  register({ landmarks }, ctx) {
    const marks = table(landmarks, ctx).map((row) => row.map(Number));
    const basis = marks.map(([x, y]) => [x, y, 1]);
    const normal = [0, 1, 2].map((i) => [0, 1, 2].map((k) => basis.reduce((s, b) => s + b[i] * b[k], 0)));
    const rows = [2, 3].map((axis) =>
      solve3(normal, [0, 1, 2].map((i) => basis.reduce((s, b, n) => s + b[i] * marks[n][axis], 0))));
    const errors = marks.map((mark, n) => Math.hypot(...rows.map((row, axis) =>
      row.reduce((s, value, i) => s + value * basis[n][i], 0) - mark[2 + axis])));
    const determinant = rows[0][0] * rows[1][1] - rows[0][1] * rows[1][0];
    const rms = Math.sqrt(errors.reduce((s, e) => s + e * e, 0) / errors.length);
    // A mirrored slide fits perfectly, so a small error alone proves nothing.
    const good = determinant > 0 && rms <= 0.5;
    return {
      metrics: { rms_um: rms, max_um: Math.max(...errors), determinant },
      rows,
      qc: good ? 'pass' : 'flagged',
    };
  },

  assign({ cells, expression, regions, transform, signature }, ctx) {
    const matrix = JSON.parse(read(transform, ctx));
    const genes = read(expression, ctx).split('\n', 1)[0].split(',').slice(1);
    const wanted = signature.map((gene) => genes.indexOf(gene));
    if (wanted.includes(-1)) throw new Error('signature gene is not in the expression table');
    const [places, counts] = [unique(table(cells, ctx), 'cells'), unique(table(expression, ctx), 'expression')];
    if (places.size !== counts.size || [...places.keys()].some((id) => !counts.has(id))) {
      throw new Error('cells and expression do not hold the same cell_id values');
    }
    const areas = Object.entries(JSON.parse(read(regions, ctx))).sort(([a], [b]) => (a < b ? -1 : 1));
    const rows = areas.map(([, polygon]) => {
      const members = [...places].filter(([, [x, y]]) =>
        inside(matrix.map(([a, b, c]) => a * x + b * y + c), polygon)).map(([id]) => counts.get(id));
      const totals = genes.map((_, g) => members.reduce((s, row) => s + row[g], 0));
      return [members.length, ...totals, wanted.reduce((s, g) => s + totals[g], 0) / members.length];
    });
    const assigned = rows.reduce((s, row) => s + row[0], 0);
    return { metrics: { cells: places.size, assigned }, rows, qc: assigned === places.size ? 'pass' : 'flagged' };
  },
};
