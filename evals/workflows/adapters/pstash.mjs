// Stand-in for pStash: reads ABIF base calls and compares them with a reference.
import fs from 'node:fs';

function readAbif(file) {
  const raw = fs.readFileSync(file);
  if (raw.toString('latin1', 0, 4) !== 'ABIF') throw new Error('not an ABIF trace');
  const [count, start] = [raw.readUInt32BE(18), raw.readUInt32BE(26)];
  const tags = {};
  for (let i = 0; i < count; i += 1) {
    const at = start + 28 * i;
    const data = raw.readUInt32BE(at + 20);
    tags[raw.toString('latin1', at, at + 4)] = raw.subarray(data, data + raw.readUInt32BE(at + 16));
  }
  return { bases: tags.PBAS.toString('latin1'), quality: [...tags.PCON] };
}

const reverse = ({ bases, quality }) => ({
  bases: [...bases].reverse().map((b) => ({ A: 'T', C: 'G', G: 'C', T: 'A' })[b]).join(''),
  quality: [...quality].reverse(),
});

/** Ungapped placement with the most matching bases. */
function place(read, reference) {
  let best = { score: -1 };
  for (let shift = 0; shift + 30 <= reference.length; shift += 1) {
    let score = 0;
    for (let i = 0; i < read.bases.length; i += 1) score += read.bases[i] === reference[shift + i] ? 1 : 0;
    if (score > best.score) best = { score, shift, read };
  }
  return best;
}

export const tools = {
  verify_sanger_ab1({ reference, tracePaths, minCoveragePercent }, ctx) {
    const fasta = fs.readFileSync(ctx.host.resolveWorkspacePath(reference), 'utf8');
    const ref = fasta.split('\n').filter((line) => !line.startsWith('>')).join('');
    const covered = new Set();
    const variants = new Set();
    for (const path of tracePaths) {
      const read = readAbif(ctx.host.resolveWorkspacePath(path));
      const [a, b] = [place(read, ref), place(reverse(read), ref)];
      const { shift, read: placed } = a.score >= b.score ? a : b;
      placed.quality.forEach((q, i) => {
        if (q < 20 || shift + i >= ref.length) return;
        covered.add(shift + i);
        if (placed.bases[i] !== ref[shift + i]) variants.add(shift + i + 1);
      });
    }
    const coverage = (100 * covered.size) / ref.length;
    const complete = coverage >= minCoveragePercent;
    return {
      metrics: {
        reference_bp: ref.length, covered_bp: covered.size, coverage_pct: coverage,
        variants: variants.size, insufficient_coverage: complete ? 0 : 1,
      },
      rows: [...variants].sort((x, y) => x - y).map((position) => [position]),
      qc: complete && variants.size === 0 ? 'pass' : 'flagged',
    };
  },
};
