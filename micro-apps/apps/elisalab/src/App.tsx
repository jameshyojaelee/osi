import { useMemo, useState } from 'react';
import {
  assignStandards,
  assignWells,
  createPlate,
  plateFromJson,
  readingsFromCsv,
  type PlateDocument,
} from '@openscienceinfra/plate-kit';
import { PlateGrid, PlateLegend } from '@openscienceinfra/plate-kit/react';
import {
  Amount,
  attempt,
  Checks,
  Choice,
  EnginePanel,
  HandoffPanel,
  NumberField,
  OpenFile,
  Problem,
  SaveFile,
  Section,
  Shell,
  Table,
} from '@openscienceinfra/app-kit/ui';
import type { EngineResults } from '@openscienceinfra/app-kit';
import {
  DEFAULT_OPTIONS,
  finishElisa,
  MODELS,
  perUnit,
  prepareElisa,
  reportToCsv,
  type ElisaOptions,
  type Model,
} from './adapter.ts';
import { sigcurvePort } from './sigcurve-port.ts';

function demoPlate(): PlateDocument {
  let plate = createPlate('ELISA_DEMO', 'IL-6 Sandwich ELISA', 96);
  plate = assignStandards(plate, {
    levels: [
      ['A1', 'A2'],
      ['B1', 'B2'],
      ['C1', 'C2'],
      ['D1', 'D2'],
      ['E1', 'E2'],
      ['F1', 'F2'],
    ],
    concentrations: [1000, 333.3, 111.1, 37.04, 12.35, 4.115],
    unit: 'pg/mL',
  });
  plate = assignWells(plate, ['G1', 'G2'], {
    role: 'blank',
    unitId: null,
    condition: 'Assay Buffer',
    dilutionFactor: null,
    replicateGroup: 'BLK',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['A3', 'A4'], {
    role: 'sample',
    unitId: 'Mouse_01',
    condition: 'Treated',
    dilutionFactor: 4,
    replicateGroup: 'S1',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['B3', 'B4'], {
    role: 'sample',
    unitId: 'Mouse_02',
    condition: 'Vehicle',
    dilutionFactor: 2,
    replicateGroup: 'S2',
    concentration: null,
    concentrationUnit: null,
  });
  return plate;
}

const DEMO_READINGS = [
  'well,value',
  'A1,2.85', 'A2,2.82',
  'B1,2.52', 'B2,2.49',
  'C1,1.81', 'C2,1.85',
  'D1,0.96', 'D2,0.94',
  'E1,0.42', 'E2,0.41',
  'F1,0.20', 'F2,0.21',
  'G1,0.08', 'G2,0.08',
  'A3,1.52', 'A4,1.49',
  'B3,0.68', 'B4,0.66',
].join('\n');

const MODEL_OPTIONS = Object.fromEntries(Object.entries(MODELS).map(([k, v]) => [k, v.label])) as Record<Model, string>;
const WEIGHTING_OPTIONS: Record<ElisaOptions['weighting'], string> = {
  none: 'Unweighted (1)',
  '1/Y': '1/Y weighting',
  '1/Y2': '1/Y² weighting',
};

export function App() {
  const [plate, setPlate] = useState<PlateDocument>(demoPlate);
  const [readingsCsv, setReadingsCsv] = useState<string>(DEMO_READINGS);
  const [model, setModel] = useState<Model>(DEFAULT_OPTIONS.model);
  const [weighting, setWeighting] = useState<ElisaOptions['weighting']>(DEFAULT_OPTIONS.weighting);
  const [maxCv, setMaxCv] = useState<string>(String(DEFAULT_OPTIONS.maxCvPercent));
  const [engineResults, setEngineResults] = useState<EngineResults | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  const port = useMemo(() => sigcurvePort(), []);
  const prepared = useMemo(
    () =>
      attempt(() =>
        prepareElisa({
          plate,
          readings: readingsFromCsv(readingsCsv, plate.format),
          options: {
            ...DEFAULT_OPTIONS,
            model,
            weighting,
            maxCvPercent: Number(maxCv),
          },
        }),
      ),
    [plate, readingsCsv, model, weighting, maxCv],
  );

  const report = useMemo(() => {
    if (!prepared.value || !engineResults) return null;
    return attempt(() => finishElisa(prepared.value, engineResults));
  }, [prepared, engineResults]);

  const units = useMemo(() => (report?.value ? perUnit(report.value) : []), [report]);
  const csv = useMemo(() => (report?.value ? reportToCsv(report.value) : ''), [report]);

  return (
    <Shell
      title="ElisaLab"
      purpose="Plate-oriented ELISA workflow (blank subtraction, dilution accounting, CV and recovery QC) delegating 4PL/5PL curve fitting and interpolation to SigCurve."
    >
      <Section title="1. Plate map & reader values">
        <div className="fields">
          <OpenFile
            label="Load osi.plate/1 JSON"
            accept=".json,application/json"
            onText={(text) => {
              const res = attempt(() => plateFromJson(text));
              setImportError(res.error);
              if (res.value) {
                setPlate(res.value);
                setEngineResults(null);
              }
            }}
          />
          <OpenFile
            label="Load readings CSV"
            accept=".csv,text/csv"
            onText={(text) => {
              setReadingsCsv(text);
              setEngineResults(null);
            }}
          />
        </div>
        <Problem>{importError}</Problem>
        <PlateGrid plate={plate} />
        <PlateLegend />
      </Section>

      <Section title="2. Curve fit options (delegated to SigCurve)">
        <div className="fields">
          <Choice label="Model" value={model} options={MODEL_OPTIONS} onChange={(v) => { setModel(v); setEngineResults(null); }} />
          <Choice label="Weighting" value={weighting} options={WEIGHTING_OPTIONS} onChange={(v) => { setWeighting(v); setEngineResults(null); }} />
          <NumberField label="Max replicate CV (%)" value={maxCv} onChange={(v) => { setMaxCv(v); setEngineResults(null); }} />
        </div>
        {prepared.value ? (
          <EnginePanel plan={prepared.value.plan} port={port} engineName="SigCurve" onResults={setEngineResults} />
        ) : (
          <Problem>{prepared.error}</Problem>
        )}
      </Section>

      {report?.error && <Problem>{report.error}</Problem>}

      {report?.value && (
        <>
          <Section title="3. Standard curve & QC">
            <p>
              {report.value.curve.model} via {report.value.engine.app} ({report.value.engine.via}) · R² ={' '}
              {report.value.curve.rSquared?.toFixed(4) ?? 'not reported'} · {report.value.curve.points} standard wells
            </p>
            <Checks checks={report.value.checks} />
          </Section>

          <Section title="4. Sample concentrations">
            <Table
              caption="Per-group concentrations (blank subtracted and multiplied by dilution factor)"
              head={['Group', 'Unit', 'Condition', 'Dilution', 'Signal', 'CV %', 'In Well', 'In Sample']}
              rows={report.value.samples.map((s) => [
                s.replicateGroup,
                s.unitId ?? '—',
                s.condition ?? '—',
                `1:${s.dilutionFactor}`,
                <Amount key="sig" q={s.signal} />,
                s.cvPercent === null ? '—' : `${s.cvPercent.toFixed(1)}%`,
                <Amount key="w" q={s.inWell} />,
                <Amount key="s" q={s.inSample} />,
              ])}
            />
            {units.length > 0 && (
              <Table
                caption="Biological unit summary (technical replicates and dilutions do not inflate n)"
                head={['Biological unit', 'Condition', 'Dilutions averaged', 'Concentration']}
                rows={units.map((u) => [u.unitId, u.condition, String(u.dilutions), <Amount key="c" q={u.concentration} />])}
              />
            )}
          </Section>

          <Section title="5. Export & handoff">
            <div className="actions">
              <SaveFile name={`${plate.plateId}-elisalab.csv`} text={csv} type="text/csv">
                Save CSV table
              </SaveFile>
              <SaveFile name={`${plate.plateId}-elisalab.json`} text={`${JSON.stringify(report.value, null, 2)}\n`}>
                Save report JSON
              </SaveFile>
            </div>
            <HandoffPanel
              targets={{ sigcurve: 'SigCurve', figsmith: 'FigSmith' }}
              request={{
                fromApp: 'elisalab',
                payloadContract: 'osi.table/1',
                mimeType: 'text/csv',
                fileName: `${plate.plateId}-elisalab.csv`,
                label: `${plate.label} ELISA concentrations`,
                payload: csv,
              }}
            />
          </Section>
        </>
      )}
    </Shell>
  );
}
