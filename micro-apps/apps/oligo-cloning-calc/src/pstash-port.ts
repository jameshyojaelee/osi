import {
  analyzeHeteroDimer,
  analyzeSecondaryStructure,
  calculatePairTa,
  calculateTm,
} from '@engine/pstash-thermodynamics';
import { invalid, type EnginePort } from '@openscienceinfra/app-kit';

declare const __PSTASH_VERSION__: string;

/**
 * Answers `pstash.oligo_thermodynamics` using pStash's own thermodynamics module linked at build time.
 * Zero thermodynamic parameters or equations are reimplemented here.
 */
export function pstashPort(): EnginePort {
  return {
    engine: { app: 'pstash', version: __PSTASH_VERSION__, via: 'linked thermodynamics module' },
    async writeFile() {
      // No scratch files are needed for pure oligo thermodynamics calls.
    },
    async call(capability, args) {
      if (capability !== 'pstash.oligo_thermodynamics') {
        invalid(`pStash is not linked for ${capability}`);
      }
      const sequence = String(args.sequence ?? '');
      const pairSequence = typeof args.pairSequence === 'string' && args.pairSequence.length > 0 ? args.pairSequence : undefined;
      const thermoParams = {
        polymerase: (args.polymerase as 'q5' | 'phusion' | 'taq' | 'basic' | undefined) ?? 'q5',
        ...(typeof args.primerConcentrationNm === 'number' ? { primerConcentrationNm: args.primerConcentrationNm } : {}),
        ...(typeof args.monovalentMm === 'number' ? { monovalentMm: args.monovalentMm } : {}),
        ...(typeof args.mg2Mm === 'number' ? { mg2Mm: args.mg2Mm } : {}),
        ...(typeof args.dntpMm === 'number' ? { dntpMm: args.dntpMm } : {}),
      };

      const fwd = calculateTm(sequence, thermoParams);
      const sec = analyzeSecondaryStructure(fwd.sequence, thermoParams);

      if (!pairSequence) {
        return {
          ok: true,
          ...fwd,
          gc_percent: fwd.gcPercent,
          hairpinTm: sec.hairpin.tm,
          hairpinDg: sec.hairpin.deltaG,
          homodimerTm: sec.selfDimer.tm,
          homodimerDg: sec.selfDimer.deltaG,
        };
      }

      const pair = calculatePairTa(fwd.sequence, pairSequence, thermoParams);
      const hetero = analyzeHeteroDimer(pair.forwardTm.sequence, pair.reverseTm.sequence, thermoParams);
      return {
        ok: true,
        ...pair.forwardTm,
        gc_percent: pair.forwardTm.gcPercent,
        hairpinTm: sec.hairpin.tm,
        hairpinDg: sec.hairpin.deltaG,
        homodimerTm: sec.selfDimer.tm,
        homodimerDg: sec.selfDimer.deltaG,
        heterodimerTm: hetero.tm,
        heterodimerDg: hetero.deltaG,
        pairTa: pair.recommendedTa,
        recommendedTa: pair.recommendedTa,
        tmDiff: pair.tmDiff,
      };
    },
  };
}
