import { describe, expect, it } from 'vitest';
import { canonicalJson, toCsv } from '../../plate-kit/src/index.ts';
import { createHandoff } from '../src/handoff.ts';
import { planSha256 } from '../src/engine.ts';
import { finishQpcr, prepareQpcr } from '../../../apps/qpcr-abs-quant/src/adapter.ts';
import { prepareBands } from '../../../apps/western-blot-quant/src/adapter.ts';
import { createPlate } from '../../plate-kit/src/schema.ts';

describe('Loop 14 micro-apps hardening', () => {
  it('neutralizes newline/BOM/pipe/control CSV formulas and rejects lone surrogates in canonicalJson', () => {
    const csv = toCsv([['\n=CMD()', '\uFEFF=1+1', '|calc', '\x01+1', '-42.5']]);
    expect(csv).toContain("'\n=CMD()");
    expect(csv).toContain("'\uFEFF=1+1");
    expect(csv).toContain("'|calc");
    expect(csv).toContain("'\x01+1");
    expect(csv).toContain(',-42.5\n');
    expect(() => canonicalJson('\uD800')).toThrow(/surrogate/i);
  });

  it('enforces case-insensitive forbidden fileNames, trailing dot/space, and SVG/PNG contract coupling', () => {
    const base = {
      fromApp: 'elisalab',
      toApp: 'sigcurve',
      payloadContract: 'osi.table/1' as const,
      mimeType: 'text/csv',
      label: 'Clean table',
      fileName: 'table.csv',
      payload: 'a,b\n1,2\n',
    };
    expect(() => createHandoff({ ...base, fileName: 'ENVELOPE.JSON' })).toThrow();
    expect(() => createHandoff({ ...base, fileName: 'Handoff.json' })).toThrow();
    expect(() => createHandoff({ ...base, fileName: 'table.csv.' })).toThrow();
    expect(() => createHandoff({ ...base, fileName: ' table.csv ' })).toThrow();
    expect(() => createHandoff({ ...base, fileName: 'evil.svg' })).toThrow();
    expect(() => createHandoff({ ...base, mimeType: 'image/png' })).toThrow();
    expect(() => createHandoff({ ...base, mimeType: 'image/svg+xml; charset=utf-8' })).toThrow();
    expect(() => createHandoff({ ...base, mimeType: 'image/png; foo=bar' })).toThrow();
  });

  it('blocks hidden .osi path segments and flags corrupt Ct tokens as import_error', () => {
    const plate = createPlate('plate1', 'test', 96);
    plate.wells[0] = { ...plate.wells[0]!, role: 'standard', replicateGroup: 'std1', concentration: 100, concentrationUnit: 'copies/well' };
    plate.wells[1] = { ...plate.wells[1]!, role: 'standard', replicateGroup: 'std2', concentration: 1000, concentrationUnit: 'copies/well' };
    plate.wells[2] = { ...plate.wells[2]!, role: 'standard', replicateGroup: 'std3', concentration: 10000, concentrationUnit: 'copies/well' };
    plate.wells[3] = { ...plate.wells[3]!, role: 'sample', replicateGroup: 'grp1', unitId: 'u1', condition: 'ctrl', dilutionFactor: 1 };

    expect(() =>
      prepareQpcr({ plate, outDir: 'Stats/.osi/escape', exportPath: 'Raw/q.csv', melt: null, singleBead: [], bulk: null }),
    ).toThrow(/dot-prefixed/i);

    expect(() =>
      prepareBands({
        imagePath: '.osi/ledger.jsonl',
        laneCount: 1,
        lanes: [{ laneIndex: 1, use: 'sample', label: 'L1', unitId: 'u1', condition: 'ctrl' }],
        target: { channelIndex: 0, window: { fromPx: 0, toPx: 10 } },
        normalizer: { channelIndex: 0, window: { fromPx: 0, toPx: 10 }, method: 'housekeeping' },
        referenceLane: 1,
      }),
    ).toThrow(/dot-prefixed/i);

    const prepared = prepareQpcr({ plate, outDir: 'Stats/run1', exportPath: 'Raw/q.csv', melt: null, singleBead: [], bulk: null });
    const mockEngine = {
      quantify: {
        summary: {
          standard_curve: { slope: -3.32, intercept: 40, r2: 0.999, efficiency: 1.0, n: 3, range_copies: [100, 10000] },
          metrics: [],
          qcChecks: [],
        },
      },
    };
    const report = finishQpcr(
      prepared,
      {
        schemaVersion: 'osi-engine-results.v1',
        planSha256: planSha256(prepared.plan),
        engine: { app: 'lab-skills', version: '1.0', via: 'cli' },
        results: mockEngine,
      },
      'well,Ct,Tm,copies,melt_status\nA4,ERR,82.0,500,pass\n',
    );
    expect(report.wells[0]!.melt).toBe('import_error');
    expect(report.wells[0]!.copies.status).toBe('refused');
  });
});
