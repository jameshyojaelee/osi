// Stand-in for the lab-skills gel script: band volumes from an 8-bit grey TIFF.
import fs from 'node:fs';

export const tools = {
  gel_quant({ config }, ctx) {
    const plan = JSON.parse(fs.readFileSync(ctx.host.resolveWorkspacePath(config), 'utf8'));
    const tiff = fs.readFileSync(ctx.host.resolveWorkspacePath(plan.image));
    const [width, pixels] = [tiff.readUInt16LE(18), tiff.readUInt32LE(8 + 2 + 5 * 12 + 8)];
    const rows = plan.lanes.map((lane) => {
      let clipped = 0;
      const volumes = plan.bands.map((band) => {
        let volume = 0;
        for (let y = band.y[0]; y < band.y[1]; y += 1) {
          for (let x = lane.x[0]; x < lane.x[1]; x += 1) {
            const value = tiff[pixels + y * width + x];
            volume += value - plan.background;
            if (value >= plan.saturated) clipped += 1;
          }
        }
        return volume;
      });
      const share = (100 * volumes[0]) / volumes.reduce((a, b) => a + b, 0);
      // A saturated band is at least this strong, so its share is a bound and not an estimate.
      return clipped ? [null, share, clipped] : [share, null, clipped];
    });
    return { rows, qc: rows.some((row) => row[2] > 0) ? 'flagged' : 'pass' };
  },
};
