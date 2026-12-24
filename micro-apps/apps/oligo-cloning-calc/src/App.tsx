import { useMemo, useState } from 'react';
import {
  Amount,
  attempt,
  Checks,
  Choice,
  EnginePanel,
  Field,
  HandoffPanel,
  NumberField,
  Problem,
  SaveFile,
  Section,
  Shell,
  Table,
} from '@openscienceinfra/app-kit/ui';
import type { EngineResults } from '@openscienceinfra/app-kit';
import {
  assemblyToCsv,
  computeAssembly,
  computeMolarity,
  finishPrimerThermo,
  planDilutions,
  preparePrimerThermo,
  type PolymeraseChoice,
} from './adapter.ts';
import { pstashPort } from './pstash-port.ts';

const POLYMERASES: Record<PolymeraseChoice, string> = {
  q5: 'NEB Q5 High-Fidelity',
  phusion: 'NEB Phusion',
  taq: 'NEB Taq / OneTaq',
  basic: 'Standard SantaLucia + Owczarzy',
};

export function App() {
  // Primer thermodynamics state
  const [fwdSeq, setFwdSeq] = useState('ATGCGATCGATCGATCGATCGC');
  const [revSeq, setRevSeq] = useState('GCTAGCTAGCGATCGATCGATG');
  const [polymerase, setPolymerase] = useState<PolymeraseChoice>('q5');
  const [thermoResults, setThermoResults] = useState<EngineResults | null>(null);

  // Molarity & dilution state
  const [molecule, setMolecule] = useState<'dsDNA' | 'ssDNA' | 'RNA'>('dsDNA');
  const [lengthNt, setLengthNt] = useState('3000');
  const [concValue, setConcValue] = useState('100');
  const [concUnit, setConcUnit] = useState<'ng_per_ul' | 'nM'>('ng_per_ul');
  const [yieldNmol, setYieldNmol] = useState('25');
  const [targetStockUm, setTargetStockUm] = useState('100');

  // Assembly stoichiometry state
  const [method, setMethod] = useState<'gibson' | 'golden_gate' | 'ligation'>('gibson');
  const [vectorName, setVectorName] = useState('pUC19-backbone');
  const [vectorBp, setVectorBp] = useState('2686');
  const [vectorMassNg, setVectorMassNg] = useState('50');
  const [vectorConc, setVectorConc] = useState('25');
  const [insertName, setInsertName] = useState('GFP-CDS');
  const [insertBp, setInsertBp] = useState('720');
  const [insertConc, setInsertConc] = useState('20');
  const [insertRatio, setInsertRatio] = useState('2');

  const port = useMemo(() => pstashPort(), []);
  const preparedThermo = useMemo(
    () => attempt(() => preparePrimerThermo({ sequence: fwdSeq, pairSequence: revSeq, polymerase })),
    [fwdSeq, revSeq, polymerase],
  );
  const thermoReport = useMemo(
    () => (preparedThermo.value && thermoResults ? attempt(() => finishPrimerThermo(preparedThermo.value, thermoResults)) : null),
    [preparedThermo, thermoResults],
  );

  const molarityReport = useMemo(
    () =>
      attempt(() =>
        computeMolarity({
          molecule,
          lengthNt: Number(lengthNt),
          value: Number(concValue),
          unit: concUnit,
        }),
      ),
    [molecule, lengthNt, concValue, concUnit],
  );

  const dilutionReport = useMemo(
    () =>
      attempt(() =>
        planDilutions({
          resuspension: {
            yieldNmol: Number(yieldNmol),
            targetStockUm: Number(targetStockUm),
            workingStockUm: 10,
            workingTotalUl: 100,
          },
        }),
      ),
    [yieldNmol, targetStockUm],
  );

  const assemblyReport = useMemo(
    () =>
      attempt(() =>
        computeAssembly({
          method,
          vectorName,
          vectorLengthBp: Number(vectorBp),
          vectorMassNg: Number(vectorMassNg),
          vectorConcentrationNgUl: Number(vectorConc),
          inserts: [
            {
              name: insertName,
              lengthBp: Number(insertBp),
              concentrationNgUl: Number(insertConc),
              molarRatio: Number(insertRatio),
            },
          ],
          totalReactionVolumeUl: 20,
          reactionCount: 1,
        }),
      ),
    [method, vectorName, vectorBp, vectorMassNg, vectorConc, insertName, insertBp, insertConc, insertRatio],
  );

  return (
    <Shell
      title="Oligo & Cloning Calc"
      purpose="Bench calculator for primer thermodynamics, nucleic acid molarity, oligo resuspension, and Gibson/Golden Gate/ligation stoichiometry — delegating all calculations to pStash."
    >
      <Section title="1. Primer thermodynamics (delegated to pStash)">
        <div className="fields">
          <Field label="Forward primer (5′ → 3′)">
            <input value={fwdSeq} onChange={(e) => { setFwdSeq(e.target.value); setThermoResults(null); }} />
          </Field>
          <Field label="Reverse primer (optional, 5′ → 3′)">
            <input value={revSeq} onChange={(e) => { setRevSeq(e.target.value); setThermoResults(null); }} />
          </Field>
          <Choice label="Polymerase" value={polymerase} options={POLYMERASES} onChange={(v) => { setPolymerase(v); setThermoResults(null); }} />
        </div>
        {preparedThermo.value ? (
          <EnginePanel plan={preparedThermo.value.plan} port={port} engineName="pStash" onResults={setThermoResults} />
        ) : (
          <Problem>{preparedThermo.error}</Problem>
        )}
        {thermoReport?.error && <Problem>{thermoReport.error}</Problem>}
        {thermoReport?.value && (
          <>
            <Checks checks={thermoReport.value.checks} />
            <Table
              caption={`Computed by ${thermoReport.value.engine.app} (${thermoReport.value.engine.via})`}
              head={['Metric', 'Value']}
              rows={[
                ['Tm (polymerase-aware)', <Amount key="tm" q={thermoReport.value.tm} />],
                ['Recommended pair Ta', <Amount key="ta" q={thermoReport.value.recommendedTa} />],
                ['Pair ΔTm', <Amount key="dt" q={thermoReport.value.tmDiff} />],
                ['GC content', <Amount key="gc" q={thermoReport.value.gcPercent} />],
                ['Molecular weight', <Amount key="mw" q={thermoReport.value.molecularWeightDa} />],
                ['Hairpin ΔG', <Amount key="hp" q={thermoReport.value.hairpinDg} />],
                ['Self-dimer ΔG', <Amount key="sd" q={thermoReport.value.homodimerDg} />],
                ['Heterodimer ΔG', <Amount key="hd" q={thermoReport.value.heterodimerDg} />],
              ]}
            />
          </>
        )}
      </Section>

      <Section title="2. Molarity & oligo resuspension">
        <div className="fields">
          <Choice label="Molecule" value={molecule} options={{ dsDNA: 'dsDNA', ssDNA: 'ssDNA', RNA: 'RNA' }} onChange={setMolecule} />
          <NumberField label="Length (bp or nt)" value={lengthNt} onChange={setLengthNt} />
          <NumberField label="Concentration" value={concValue} onChange={setConcValue} />
          <Choice label="Input unit" value={concUnit} options={{ ng_per_ul: 'ng/µL', nM: 'nM' }} onChange={setConcUnit} />
          <NumberField label="Lyophilized yield (nmol)" value={yieldNmol} onChange={setYieldNmol} />
          <NumberField label="Target stock (µM)" value={targetStockUm} onChange={setTargetStockUm} />
        </div>
        {molarityReport.value ? (
          <Table
            caption="Nucleic acid unit conversions (pStash bio-core)"
            head={['ng/µL', 'nM', 'pmol/µL', 'copies/µL', 'MW (Da)']}
            rows={[
              [
                <Amount key="ng" q={molarityReport.value.ngPerUl} />,
                <Amount key="nm" q={molarityReport.value.nM} />,
                <Amount key="pm" q={molarityReport.value.pmolPerUl} />,
                <Amount key="cp" q={molarityReport.value.copiesPerUl} />,
                molarityReport.value.result.molecularWeightDa.toLocaleString(),
              ],
            ]}
          />
        ) : (
          <Problem>{molarityReport.error}</Problem>
        )}
        {dilutionReport.value?.resuspension ? (
          <p>
            Resuspend {dilutionReport.value.resuspension.yieldNmol} nmol in{' '}
            <strong>{dilutionReport.value.resuspension.bufferToAddUl} µL</strong> TE for{' '}
            {dilutionReport.value.resuspension.targetStockUm} µM stock; for 100 µL at 10 µM working stock add{' '}
            {dilutionReport.value.resuspension.workingStockTransferUl} µL stock + {dilutionReport.value.resuspension.workingWaterUl} µL water.
          </p>
        ) : (
          <Problem>{dilutionReport.error}</Problem>
        )}
      </Section>

      <Section title="3. Assembly stoichiometry">
        <div className="fields">
          <Choice
            label="Method"
            value={method}
            options={{ gibson: 'Gibson / NEBuilder HiFi', golden_gate: 'Golden Gate', ligation: 'T4 Ligation' }}
            onChange={setMethod}
          />
          <Field label="Vector name">
            <input value={vectorName} onChange={(e) => setVectorName(e.target.value)} />
          </Field>
          <NumberField label="Vector length (bp)" value={vectorBp} onChange={setVectorBp} />
          <NumberField label="Vector mass (ng)" value={vectorMassNg} onChange={setVectorMassNg} />
          <NumberField label="Vector conc (ng/µL)" value={vectorConc} onChange={setVectorConc} />
        </div>
        <div className="fields">
          <Field label="Insert name">
            <input value={insertName} onChange={(e) => setInsertName(e.target.value)} />
          </Field>
          <NumberField label="Insert length (bp)" value={insertBp} onChange={setInsertBp} />
          <NumberField label="Insert conc (ng/µL)" value={insertConc} onChange={setInsertConc} />
          <NumberField label="Insert:Vector molar ratio" value={insertRatio} onChange={setInsertRatio} />
        </div>
        {assemblyReport.value ? (
          <>
            <Checks checks={assemblyReport.value.checks} />
            <Table
              caption="Assembly reaction setup (20 µL total via pStash bio-core)"
              head={['Reagent', 'Mass (ng)', 'pmol', 'Volume / rxn (µL)', 'Note']}
              rows={assemblyReport.value.result.lines.map((l) => [
                l.reagent,
                l.requiredMassNg === undefined ? '—' : String(l.requiredMassNg),
                l.pmol === undefined ? '—' : String(l.pmol),
                String(l.volumePerRxnUl),
                l.warning ?? '—',
              ])}
            />
            <div className="actions">
              <SaveFile name="assembly-recipe.csv" text={assemblyToCsv(assemblyReport.value)} type="text/csv">
                Save recipe CSV
              </SaveFile>
            </div>
            <HandoffPanel
              targets={{ pstash: 'pStash', figsmith: 'FigSmith' }}
              request={{
                fromApp: 'oligo-cloning-calc',
                payloadContract: 'osi.table/1',
                mimeType: 'text/csv',
                fileName: 'assembly-recipe.csv',
                label: `${vectorName} ${method} assembly recipe`,
                payload: assemblyToCsv(assemblyReport.value),
              }}
            />
          </>
        ) : (
          <Problem>{assemblyReport.error}</Problem>
        )}
      </Section>
    </Shell>
  );
}
