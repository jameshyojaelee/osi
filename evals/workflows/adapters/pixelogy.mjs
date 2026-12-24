// Stand-in for Pixelogy: counts stained pixels in an uncompressed 8-bit RGB TIFF.
import fs from 'node:fs';

export const tools = {
  pixelogy_pathology_analyze({ assay, filePath }, ctx) {
    if (assay !== 'ihc') throw new Error(`stand-in has no ${assay}`);
    const tiff = fs.readFileSync(ctx.host.resolveWorkspacePath(filePath));
    const ifd = tiff.readUInt32LE(4);
    const tags = {};
    for (let i = 0; i < tiff.readUInt16LE(ifd); i += 1) {
      const at = ifd + 2 + 12 * i;
      const short = tiff.readUInt16LE(at + 2) === 3 && tiff.readUInt32LE(at + 4) === 1;
      tags[tiff.readUInt16LE(at)] = short ? tiff.readUInt16LE(at + 8) : tiff.readUInt32LE(at + 8);
    }
    let tissue = 0;
    let positive = 0;
    for (let at = tags[273]; at < tags[273] + tags[279]; at += 3) {
      const [r, g, b] = tiff.subarray(at, at + 3);
      if (r + g + b >= 660) continue; // glass
      tissue += 1;
      if (r > b) positive += 1; // brown rather than blue
    }
    if (tissue === 0) return { metrics: { tissue_px: 0 }, qc: 'flagged' };
    return {
      metrics: { tissue_px: tissue, positive_px: positive, positive_pct: (100 * positive) / tissue },
    };
  },
};
