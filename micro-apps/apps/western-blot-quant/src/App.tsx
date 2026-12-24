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
  blotToCsv,
  finishBlot,
  prepareBands,
  prepareNormalization,
  type BlotInput,
  type BlotLane,
} from './adapter.ts';

function defaultLanes(): BlotLane[] {
  return [
    { laneIndex: 1, use: 'ladder', label: 'Ladder', unitId: null, condition: null },
    { laneIndex: 2, use: 'sample', label: 'Ctrl 1', unitId: 'Mouse_01', condition: 'Control' },
    { laneIndex: 3, use: 'sample', label: 'Ctrl 2', unitId: 'Mouse_02', condition: 'Control' },
    { laneIndex: 4, use: 'sample', label: 'Treat 1', unitId: 'Mouse_03', condition: 'Treated' },
    { laneIndex: 5, use: 'sample', label: 'Treat 2', unitId: 'Mouse_04', condition: 'Treated' },
  ];
}

export function App() {
  const [imagePath, setImagePath] = useState('Raw/blot_01.tif');
  const [lanes, setLanes] = useState<BlotLane[]>(defaultLanes);
  const [targetChannel, setTargetChannel] = useState('0');
  const [targetFrom, setTargetFrom] = useState('120');
  const [targetTo, setTargetTo] = useState('180');
  const [normChannel, setNormChannel] = useState('1');
  const [normFrom, setNormFrom] = useState('220');
  const [normTo, setNormTo] = useState('280');
  const [method, setMethod] = useState<'housekeeping' | 'total_protein'>('housekeeping');
  const [referenceLane, setReferenceLane] = useState('2');
  const [bandResults, setBandResults] = useState<EngineResults | null>(null);
  const [normResults, setNormResults] = useState<EngineResults | null>(null);

  const input = useMemo<BlotInput>(
    () => ({
      imagePath,
      laneCount: lanes.length,
      lanes,
      target: { channelIndex: Number(targetChannel), window: { fromPx: Number(targetFrom), toPx: Number(targetTo) } },
      normalizer: {
        channelIndex: Number(normChannel),
        window: { fromPx: Number(normFrom), toPx: Number(normTo) },
        method,
      },
      referenceLane: Number(referenceLane),
    }),
    [imagePath, lanes, targetChannel, targetFrom, targetTo, normChannel, normFrom, normTo, method, referenceLane],
  );

  const bandPlan = useMemo(() => attempt(() => prepareBands(input)), [input]);
  const preparedNorm = useMemo(
    () => (bandResults ? attempt(() => prepareNormalization(input, bandResults)) : null),
    [input, bandResults],
  );
  const report = useMemo(
    () => (preparedNorm?.value && normResults ? attempt(() => finishBlot(input, preparedNorm.value, normResults)) : null),
    [input, preparedNorm, normResults],
  );

  const updateLane = (index: number, patch: Partial<BlotLane>) => {
    setLanes((prev) => prev.map((l, i) => (i === index ? { ...l, ...patch } : l)));
    setBandResults(null);
    setNormResults(null);
  };

  return (
    <Shell
      title="Western Blot Quant"
      purpose="Guided gel and blot densitometry workflow preserving biological units, spatial um_per_px calibration status, and clipped-pixel bounds — delegating band measurement and normalization to Pixelogy."
    >
      <Section title="1. Blot image & channel windows">
        <div className="fields">
          <Field label="Vault image path">
            <input value={imagePath} onChange={(e) => { setImagePath(e.target.value); setBandResults(null); }} />
          </Field>
          <Choice
            label="Normalization method"
            value={method}
            options={{ housekeeping: 'Housekeeping protein', total_protein: 'Total protein stain' }}
            onChange={(v) => { setMethod(v); setNormResults(null); }}
          />
          <NumberField label="Reference lane" value={referenceLane} onChange={(v) => { setReferenceLane(v); setNormResults(null); }} />
        </div>
        <div className="fields">
          <NumberField label="Target channel" value={targetChannel} onChange={(v) => { setTargetChannel(v); setBandResults(null); }} />
          <NumberField label="Target window from (px)" value={targetFrom} onChange={(v) => { setTargetFrom(v); setNormResults(null); }} />
          <NumberField label="Target window to (px)" value={targetTo} onChange={(v) => { setTargetTo(v); setNormResults(null); }} />
          <NumberField label="Normalizer channel" value={normChannel} onChange={(v) => { setNormChannel(v); setBandResults(null); }} />
          <NumberField label="Normalizer window from (px)" value={normFrom} onChange={(v) => { setNormFrom(v); setNormResults(null); }} />
          <NumberField label="Normalizer window to (px)" value={normTo} onChange={(v) => { setNormTo(v); setNormResults(null); }} />
        </div>
      </Section>

      <Section title="2. Lane assignments">
        <Table
          caption="Assign each lane explicitly; every sample lane must name its biological unit (unitId)"
          head={['Lane', 'Use', 'Label', 'Biological unit', 'Condition']}
          rows={lanes.map((lane, i) => [
            String(lane.laneIndex),
            <select
              key="use"
              value={lane.use}
              onChange={(e) => updateLane(i, { use: e.target.value as BlotLane['use'] })}
            >
              <option value="sample">Sample</option>
              <option value="ladder">Ladder</option>
              <option value="skip">Skip</option>
            </select>,
            <input key="label" value={lane.label} onChange={(e) => updateLane(i, { label: e.target.value })} />,
            <input
              key="unit"
              value={lane.unitId ?? ''}
              disabled={lane.use !== 'sample'}
              onChange={(e) => updateLane(i, { unitId: e.target.value || null })}
            />,
            <input
              key="cond"
              value={lane.condition ?? ''}
              disabled={lane.use !== 'sample'}
              onChange={(e) => updateLane(i, { condition: e.target.value || null })}
            />,
          ])}
        />
      </Section>

      <Section title="3. Step A — Measure bands with Pixelogy">
        {bandPlan.value ? (
          <EnginePanel plan={bandPlan.value} port={null} engineName="Pixelogy" onResults={(r) => { setBandResults(r); setNormResults(null); }} />
        ) : (
          <Problem>{bandPlan.error}</Problem>
        )}
      </Section>

      {preparedNorm?.error && <Problem>{preparedNorm.error}</Problem>}

      {preparedNorm?.value && (
        <Section title="4. Step B — Normalize with Pixelogy">
          <p>
            Spatial calibration:{' '}
            {preparedNorm.value.calibration.status === 'measured'
              ? `${preparedNorm.value.calibration.umPerPx} µm/px (measured)`
              : 'refused (missing um_per_px)'}
          </p>
          {preparedNorm.value.plan ? (
            <EnginePanel plan={preparedNorm.value.plan} port={null} engineName="Pixelogy" onResults={setNormResults} />
          ) : (
            <Problem>Reference lane has no usable target and normalizer bands inside the selected windows.</Problem>
          )}
        </Section>
      )}

      {report?.error && <Problem>{report.error}</Problem>}

      {report?.value && (
        <>
          <Section title="5. Densitometry results & clipping bounds">
            <Checks checks={report.value.checks} />
            <Table
              caption="Clipped bands propagate as lower/upper bounds or refusals — never silent exact ratios"
              head={['Lane', 'Unit', 'Condition', 'Target', 'Normalizer', 'Ratio', 'Fold change']}
              rows={report.value.rows.map((r) => [
                `${r.lane.laneIndex} (${r.lane.label})`,
                r.lane.unitId ?? '—',
                r.lane.condition ?? '—',
                <Amount key="t" q={r.target} />,
                <Amount key="n" q={r.normalizer} />,
                <Amount key="r" q={r.ratio} />,
                <Amount key="f" q={r.foldChange} />,
              ])}
            />
          </Section>

          <Section title="6. Export & handoff">
            <div className="actions">
              <SaveFile name="western-blot-quant.csv" text={blotToCsv(report.value)} type="text/csv">
                Save CSV table
              </SaveFile>
              <SaveFile name="western-blot-quant.json" text={`${JSON.stringify(report.value, null, 2)}\n`}>
                Save report JSON
              </SaveFile>
            </div>
            <HandoffPanel
              targets={{ sigcurve: 'SigCurve', figsmith: 'FigSmith' }}
              request={{
                fromApp: 'western-blot-quant',
                payloadContract: 'osi.table/1',
                mimeType: 'text/csv',
                fileName: 'western-blot-quant.csv',
                label: 'Western blot normalized densitometry',
                payload: blotToCsv(report.value),
                calibration: report.value.calibration,
              }}
            />
          </Section>
        </>
      )}
    </Shell>
  );
}
