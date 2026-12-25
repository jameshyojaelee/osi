import { fitNonlinear, interpolateUnknowns, type NonlinearFitResult } from '@engine/sigcurve-nlreg';
import { parseCsv } from '@openscienceinfra/plate-kit';
import { invalid, type EnginePort } from '@openscienceinfra/app-kit';

declare const __SIGCURVE_VERSION__: string;

/**
 * Answers the three SigCurve calls of an ElisaLab plan with SigCurve's own regression module, linked at build
 * time. It only translates arguments and results. A test compares it with the shipped SigCurve server.
 */
export function sigcurvePort(): EnginePort {
  const files = new Map<string, string>();
  let table: { xs: number[]; ys: number[] } | null = null;
  let fitted: { id: string; equationId: string; fit: NonlinearFitResult } | null = null;

  const answer: Record<string, (args: Record<string, unknown>) => unknown> = {
    'sigcurve.import_file': ({ filePath }) => {
      const text = files.get(String(filePath)) ?? invalid('The plan does not contain this file');
      const rows = parseCsv(text).slice(1).map((r) => r.map(Number));
      table = { xs: rows.map((r) => r[0]!), ys: rows.map((r) => r[1]!) };
      return { ok: true, tableIds: ['linked-table'] };
    },
    'sigcurve.fit_curve': ({ id, equationId, weighting, alpha }) => {
      if (!table) return invalid('Import the standards first');
      const fit = fitNonlinear(table.xs, table.ys, String(equationId), {
        weighting: weighting as 'none',
        confidenceLevel: 1 - Number(alpha),
      });
      fitted = { id: String(id), equationId: String(equationId), fit };
      return {
        analysisId: fitted.id,
        result: {
          equationFormula: fit.formula,
          fits: [{
            converged: fit.converged,
            ambiguous: fit.ambiguous,
            illConditioned: Boolean((fit as { illConditioned?: boolean }).illConditioned),
            nPoints: fit.n,
            rSquared: fit.rSquared,
            parameters: fit.parameterList.map((p) => ({ name: p.name, value: p.estimate, ciLower: p.waldLower, ciUpper: p.waldUpper })),
          }],
        },
      };
    },
    'sigcurve.interpolate_unknowns': ({ analysisId, direction, values }) => {
      if (!table || fitted?.id !== analysisId) return invalid('Fit the curve first');
      const interpolated = interpolateUnknowns({
        direction: direction as 'x_from_y',
        values: values as number[],
        equation: fitted!.equationId,
        fit: fitted!.fit,
        dataXRange: [Math.min(...table.xs), Math.max(...table.xs)],
      });
      return { analysisId, interpolated };
    },
  };

  return {
    engine: { app: 'sigcurve', version: __SIGCURVE_VERSION__, via: 'linked regression module' },
    async writeFile(path, content) {
      files.set(path, content);
    },
    async call(capability, args) {
      return (answer[capability] ?? invalid(`SigCurve is not linked for ${capability}`))(args);
    },
  };
}
