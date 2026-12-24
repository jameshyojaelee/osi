import { useMemo, useState } from 'react';
import {
  assignStandards,
  assignWells,
  createPlate,
  plateFromJson,
  type PlateDocument,
} from '@openscienceinfra/plate-kit';
import { PlateGrid, PlateLegend } from '@openscienceinfra/plate-kit/react';
import {
  Amount,
  attempt,
  Checks,
  EnginePanel,
  Field,
  HandoffPanel,
  NumberField,
  OpenFile,
  Problem,
  SaveFile,
  Section,
  Shell,
  Table,
} from '@openscienceinfra/app-kit/ui';
import { formatQuantity, type EngineResults } from '@openscienceinfra/app-kit';
import { COPIES, finishQpcr, prepareQpcr, qpcrToCsv, summaryLines } from './adapter.ts';

function demoPlate(): PlateDocument {
  let plate = createPlate('QPCR_DEMO', 'Absolute Copy Quantification', 96);
  plate = assignStandards(plate, {
    levels: [
      ['A1', 'A2', 'A3'],
      ['B1', 'B2', 'B3'],
      ['C1', 'C2', 'C3'],
      ['D1', 'D2', 'D3'],
      ['E1', 'E2', 'E3'],
    ],
    concentrations: [1e7, 1e6, 1e5, 1e4, 1e3],
    unit: COPIES,
  });
  plate = assignWells(plate, ['F1', 'F2'], {
    role: 'blank',
    unitId: null,
    condition: 'NTC',
    dilutionFactor: null,
    replicateGroup: 'NTC',
    concentration: null,
    concentrationUnit: null,
  });
  plate = assignWells(plate, ['A4', 'A5', 'A6'], {
    role: 'sample',
    unitId: 'Donor_01',
    condition: 'Library_A',
    dilutionFactor: 10,
    replicateGroup: 'BULK_A',
    concentration: null,
    concentrationUnit: null,
  });
  return plate;
}

export function App() {
  const [plate, setPlate] = useState<PlateDocument>(demoPlate);
  const [exportPath, setExportPath] = useState('Raw/quantstudio_export.xls');
  const [outDir, setOutDir] = useState('Stats/qpcr-abs-quant/run1');
  const [productTm, setProductTm] = useState('82.5');
  const [tmTol, setTmTol] = useState('1.5');
  const [useMelt, setUseMelt] = useState(true);
  const [engineResults, setEngineResults] = useState<EngineResults | null>(null);
  const [wellsCsv, setWellsCsv] = useState<string>('');
  const [importError, setImportError] = useState<string | null>(null);

  const prepared = useMemo(
    () =>
      attempt(() =>
        prepareQpcr({
          plate,
          exportPath,
          outDir,
          melt: useMelt ? { productTm: Number(productTm), tolerance: Number(tmTol) } : null,
          singleBead: [],
          bulk: null,
        }),
      ),
    [plate, exportPath, outDir, useMelt, productTm, tmTol],
  );

  const report = useMemo(() => {
    if (!prepared.value || !engineResults || wellsCsv.trim() === '') return null;
    return attempt(() => finishQpcr(prepared.value, engineResults, wellsCsv));
  }, [prepared, engineResults, wellsCsv]);

  return (
    <Shell
      title="qPCR Abs Quant"
      purpose="Plate-driven absolute qPCR quantification with standard curve setup, melt-curve QC, and single-well/bulk formatting — delegating calculation to lab-skills qpcr-quant."
    >
      <Section title="1. Plate map & QuantStudio export">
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
          <Field label="QuantStudio export path (vault)">
            <input value={exportPath} onChange={(e) => { setExportPath(e.target.value); setEngineResults(null); }} />
          </Field>
          <Field label="Output directory (Stats/...)">
            <input value={outDir} onChange={(e) => { setOutDir(e.target.value); setEngineResults(null); }} />
          </Field>
        </div>
        <div className="fields">
          <Field label="Evaluate melt curve">
            <input type="checkbox" checked={useMelt} onChange={(e) => { setUseMelt(e.target.checked); setEngineResults(null); }} />
          </Field>
          {useMelt && (
            <>
              <NumberField label="Expected product Tm (°C)" value={productTm} onChange={(v) => { setProductTm(v); setEngineResults(null); }} />
              <NumberField label="Tm tolerance (± °C)" value={tmTol} onChange={(v) => { setTmTol(v); setEngineResults(null); }} />
            </>
          )}
        </div>
        <Problem>{importError}</Problem>
        <PlateGrid plate={plate} />
        <PlateLegend />
      </Section>

      <Section title="2. Run with lab-skills (qpcr-quant)">
        {prepared.value ? (
          <>
            <EnginePanel plan={prepared.value.plan} port={null} engineName="lab-skills (qpcr-quant)" onResults={setEngineResults} />
            <OpenFile label="Open engine wells.csv" accept=".csv,text/csv" onText={setWellsCsv} />
          </>
        ) : (
          <Problem>{prepared.error}</Problem>
        )}
      </Section>

      {report?.error && <Problem>{report.error}</Problem>}

      {report?.value && (
        <>
          <Section title="3. Standard curve & melt QC">
            <ul>
              {summaryLines(report.value, formatQuantity).map((line, i) => (
                <li key={i}>{line}</li>
              ))}
            </ul>
            <Checks checks={report.value.checks} />
          </Section>

          <Section title="4. Per-well copy quantification">
            <Table
              caption="Wells outside standard range become bounds; failed melt peaks are refused"
              head={['Well', 'Group', 'Unit', 'Dilution', 'Ct', 'Tm', 'Melt', 'Copies/well']}
              rows={report.value.wells.map((w) => [
                w.well,
                w.replicateGroup,
                w.unitId ?? '—',
                w.dilutionFactor === null ? '—' : `1:${w.dilutionFactor}`,
                w.ct === null ? 'Undet.' : w.ct.toFixed(2),
                w.tm === null ? '—' : `${w.tm.toFixed(1)} °C`,
                w.melt,
                <Amount key="c" q={w.copies} />,
              ])}
            />
          </Section>

          <Section title="5. Export & handoff">
            <div className="actions">
              <SaveFile name={`${plate.plateId}-qpcr.csv`} text={qpcrToCsv(report.value)} type="text/csv">
                Save CSV table
              </SaveFile>
              <SaveFile name={`${plate.plateId}-qpcr.json`} text={`${JSON.stringify(report.value, null, 2)}\n`}>
                Save report JSON
              </SaveFile>
            </div>
            <HandoffPanel
              targets={{ sigcurve: 'SigCurve', figsmith: 'FigSmith' }}
              request={{
                fromApp: 'qpcr-abs-quant',
                payloadContract: 'osi.table/1',
                mimeType: 'text/csv',
                fileName: `${plate.plateId}-qpcr.csv`,
                label: `${plate.label} absolute qPCR quantification`,
                payload: qpcrToCsv(report.value),
              }}
            />
          </Section>
        </>
      )}
    </Shell>
  );
}
