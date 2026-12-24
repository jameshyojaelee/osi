import type { WellRole } from './schema.ts';

/** Six Okabe-Ito colors that stay apart under the common forms of color blindness. */
export const OKABE_ITO = {
  orange: '#E69F00',
  skyBlue: '#56B4E9',
  green: '#009E73',
  blue: '#0072B2',
  vermillion: '#D55E00',
  purple: '#CC79A7',
} as const;

/** Color is never the only cue: every filled well also shows its letter. */
export const ROLE_STYLE: Record<WellRole, { label: string; mark: string; color: string | null }> = {
  sample: { label: 'Sample', mark: 'S', color: OKABE_ITO.skyBlue },
  standard: { label: 'Standard', mark: 'C', color: OKABE_ITO.orange },
  blank: { label: 'Blank', mark: 'B', color: OKABE_ITO.purple },
  control_pos: { label: 'Positive control', mark: '+', color: OKABE_ITO.green },
  control_neg: { label: 'Negative control', mark: '\u2212', color: OKABE_ITO.vermillion },
  empty: { label: 'Empty', mark: '', color: null },
};
