// Stand-in for SigCurve: Welch's t test and a four-parameter logistic fit.
import fs from 'node:fs';

function readTable(sourceId, ctx) {
  const lines = fs.readFileSync(ctx.host.resolveWorkspacePath(sourceId), 'utf8').trim().split(/\r?\n/);
  const [names, ...rows] = lines.map((line) => line.split(','));
  return { names, rows: rows.map((row) => Object.fromEntries(names.map((name, i) => [name, row[i]]))) };
}

const mean = (v) => v.reduce((a, b) => a + b, 0) / v.length;
const variance = (v) => v.reduce((a, b) => a + (b - mean(v)) ** 2, 0) / (v.length - 1);

function lnGamma(x) {
  // Lanczos, g = 7.
  const c = [0.99999999999980993, 676.5203681218851, -1259.1392167224028, 771.32342877765313,
    -176.61502916214059, 12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6,
    1.5056327351493116e-7];
  const y = x - 1;
  const t = y + 7.5;
  const sum = c.slice(1).reduce((a, ci, i) => a + ci / (y + i + 1), c[0]);
  return 0.5 * Math.log(2 * Math.PI) + (y + 0.5) * Math.log(t) - t + Math.log(sum);
}

/** Regularized incomplete beta function by Lentz's continued fraction. */
function betaInc(a, b, x) {
  if (x > (a + 1) / (a + b + 2)) return 1 - betaInc(b, a, 1 - x);
  const front = Math.exp(lnGamma(a + b) - lnGamma(a) - lnGamma(b) + a * Math.log(x) + b * Math.log1p(-x)) / a;
  const guard = (v) => (Math.abs(v) < 1e-300 ? 1e-300 : v);
  let c = 1;
  let d = 1 / guard(1 - ((a + b) * x) / (a + 1));
  let h = d;
  for (let m = 1; m < 300; m += 1) {
    for (const n of [
      (m * (b - m) * x) / ((a + 2 * m - 1) * (a + 2 * m)),
      (-(a + m) * (a + b + m) * x) / ((a + 2 * m) * (a + 2 * m + 1)),
    ]) {
      d = 1 / guard(1 + n * d);
      c = guard(1 + n / c);
      h *= d * c;
    }
    if (Math.abs(d * c - 1) < 1e-15) break;
  }
  return front * h;
}

const logistic = ([bottom, top, x50, hill], x) => bottom + (top - bottom) / (1 + 10 ** ((x50 - x) * hill));

/** Solve a small linear system by Gaussian elimination with pivoting. */
function solve(matrix, vector) {
  const m = matrix.map((row, i) => [...row, vector[i]]);
  for (let i = 0; i < m.length; i += 1) {
    const pivot = m.slice(i).reduce((best, row, k) => (Math.abs(row[i]) > Math.abs(m[best][i]) ? i + k : best), i);
    [m[i], m[pivot]] = [m[pivot], m[i]];
    for (let r = 0; r < m.length; r += 1) {
      if (r === i) continue;
      const f = m[r][i] / m[i][i];
      for (let k = i; k <= m.length; k += 1) m[r][k] -= f * m[i][k];
    }
  }
  return m.map((row, i) => row[m.length] / row[i]);
}

/** Levenberg-Marquardt with a numerical Jacobian. */
function fit(points) {
  const ys = points.map((p) => p.y);
  const byDose = [...points].sort((a, b) => a.x - b.x);
  const rising = byDose.at(-1).y > byDose[0].y;
  const half = (Math.min(...ys) + Math.max(...ys)) / 2;
  const nearest = byDose.reduce((a, b) => (Math.abs(b.y - half) < Math.abs(a.y - half) ? b : a));
  let p = [Math.min(...ys), Math.max(...ys), nearest.x, rising ? 1 : -1];
  const cost = (q) => points.reduce((sum, { x, y }) => sum + (y - logistic(q, x)) ** 2, 0);
  let damping = 1e-3;
  for (let step = 0; step < 500 && damping < 1e12; step += 1) {
    const jacobian = points.map(({ x }) => p.map((value, k) => {
      const h = 1e-6 * Math.max(1, Math.abs(value));
      const at = (sign) => logistic(p.map((v, i) => (i === k ? v + sign * h : v)), x);
      return (at(1) - at(-1)) / (2 * h);
    }));
    const normal = p.map((_, i) => p.map((__, k) =>
      jacobian.reduce((sum, row) => sum + row[i] * row[k], 0) * (i === k ? 1 + damping : 1)));
    const gradient = p.map((_, i) =>
      jacobian.reduce((sum, row, n) => sum + row[i] * (points[n].y - logistic(p, points[n].x)), 0));
    const next = p.map((value, i) => value + solve(normal, gradient)[i]);
    if (next.every(Number.isFinite) && cost(next) <= cost(p)) {
      p = next;
      damping /= 10;
    } else {
      damping *= 10;
    }
  }
  return p;
}

export const tools = {
  run_hypothesis_test({ sourceId, method, groupAId, groupBId, columnIds }, ctx) {
    if (method !== 'welch_t') throw new Error(`stand-in has no ${method}`);
    const { rows } = readTable(sourceId, ctx);
    const pick = (arm) => rows.filter((r) => r.arm === arm && r[columnIds[0]] !== '').map((r) => Number(r[columnIds[0]]));
    const [a, b] = [pick(groupAId), pick(groupBId)];
    if (a.length < 2 || b.length < 2) throw new Error('each group needs two values');
    const [va, vb] = [variance(a) / a.length, variance(b) / b.length];
    const difference = mean(b) - mean(a);
    const t = difference / Math.sqrt(va + vb);
    const df = (va + vb) ** 2 / (va ** 2 / (a.length - 1) + vb ** 2 / (b.length - 1));
    const p = betaInc(df / 2, 0.5, df / (df + t * t));
    return { metrics: { n_a: a.length, n_b: b.length, difference, t, df, p } };
  },

  fit_curve({ sourceId, equationId, seriesIds }, ctx) {
    if (!/^log_(inhibitor|agonist)_4pl$/.test(equationId)) throw new Error(`stand-in has no ${equationId}`);
    const { names, rows } = readTable(sourceId, ctx);
    if (!names[0].startsWith('log10_')) throw new Error(`x is ${names[0]}, but ${equationId} needs log10 concentrations`);
    const mine = rows.filter((row) => row.series === seriesIds[0]);
    if (mine.length === 0) throw new Error('no such series; name the compound and its batch');
    const points = mine.map((row) => ({ x: Number(row[names[0]]), y: Number(row.response) }));
    if (names[0] === 'log10_molar' && points.some(({ x }) => x > 0)) {
      throw new Error('concentrations above 1 M: the values are probably log10 nM');
    }
    const doses = [...new Set(points.map((q) => q.x))].sort((a, b) => a - b);
    const means = doses.map((x) => mean(points.filter((q) => q.x === x).map((q) => q.y)));
    const noise = Math.max(...points.map((q) => Math.abs(q.y - means[doses.indexOf(q.x)])));
    if (Math.max(...means) - Math.min(...means) <= 2 * noise) {
      return { metrics: { points: points.length, no_response: 1 }, qc: 'flagged' };
    }
    const [bottom, top, x50, hill] = fit(points);
    if (x50 > doses.at(-1) || x50 < doses[0]) {
      const bound = x50 > doses.at(-1) ? { log10_ic50_at_least: doses.at(-1) } : { log10_ic50_at_most: doses[0] };
      return { metrics: { points: points.length, ...bound }, qc: 'flagged' };
    }
    return { metrics: { points: points.length, bottom, top, log10_ic50: x50, hill } };
  },
};
