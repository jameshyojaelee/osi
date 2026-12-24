// Stand-in for BondSmith: Bruker fid + acqus to a referenced peak list.
import fs from 'node:fs';
import path from 'node:path';

export const tools = {
  process_bruker_1d_nmr({ bruker_path: folder, max_peaks: limit = 20 }, ctx) {
    const dir = ctx.host.resolveWorkspacePath(folder);
    if (!fs.existsSync(path.join(dir, 'acqus'))) throw new Error('acqus is missing: no frequency axis');
    const acqus = Object.fromEntries(
      [...fs.readFileSync(path.join(dir, 'acqus'), 'utf8').matchAll(/^##\$(\w+)= (.*)$/gm)]
        .map(([, key, value]) => [key, Number(value)]));
    const raw = fs.readFileSync(path.join(dir, 'fid'));
    if (raw.length !== 4 * acqus.TD) throw new Error('fid is shorter than TD');
    const n = acqus.TD / 2;
    const spectrum = Array.from({ length: n }, (_, i) => {
      const bin = i - n / 2;
      let [re, im] = [0, 0];
      for (let k = 0; k < n; k += 1) {
        const angle = (-2 * Math.PI * ((bin * k) % n)) / n;
        const [a, b] = [raw.readInt32LE(8 * k), raw.readInt32LE(8 * k + 4)];
        re += a * Math.cos(angle) - b * Math.sin(angle);
        im += a * Math.sin(angle) + b * Math.cos(angle);
      }
      return { ppm: (acqus.O1 + (bin * acqus.SW_h) / n) / acqus.SFO1, height: Math.hypot(re, im) };
    });
    const floor = 0.1 * Math.max(...spectrum.map((p) => p.height));
    const peaks = spectrum.filter((p, i) => p.height > floor
      && p.height > (spectrum[i - 1]?.height ?? 0) && p.height > (spectrum[i + 1]?.height ?? 0));
    return {
      metrics: { peaks: peaks.length },
      rows: peaks.slice(0, limit).map((p) => [p.ppm, p.height]),
    };
  },
};
