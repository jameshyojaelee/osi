import { useMemo, useState } from 'react';
import {
  assignWells,
  clearWells,
  createPlate,
  PLATE_MIME,
  plateFromCsv,
  plateFromJson,
  plateToCsv,
  plateToJson,
  ROLE_STYLE,
  WELL_ROLES,
  type PlateDocument,
  type PlateFormat,
  type WellRole,
} from '@openscienceinfra/plate-kit';
import { PlateGrid, PlateLegend } from '@openscienceinfra/plate-kit/react';
import {
  attempt,
  Checks,
  Choice,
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
import { DOWNSTREAM_TARGETS, exportPlateDesign, summarizePlate } from './adapter.ts';

const FORMAT_OPTIONS: Record<'24' | '96' | '384', string> = {
  '24': '24-well (4 × 6)',
  '96': '96-well (8 × 12)',
  '384': '384-well (16 × 24)',
};

const ROLE_OPTIONS = Object.fromEntries(WELL_ROLES.map((r) => [r, ROLE_STYLE[r].label])) as Record<WellRole, string>;

export function App() {
  const [plate, setPlate] = useState<PlateDocument>(() => createPlate('PLATE_001', 'Assay Plate 1', 96));
  const [selected, setSelected] = useState<Set<string>>(() => new Set(['A1']));
  const [role, setRole] = useState<WellRole>('sample');
  const [unitId, setUnitId] = useState('Mouse_01');
  const [condition, setCondition] = useState('Treated');
  const [dilutionFactor, setDilutionFactor] = useState('1');
  const [replicateGroup, setReplicateGroup] = useState('S1');
  const [concentration, setConcentration] = useState('100');
  const [concentrationUnit, setConcentrationUnit] = useState('pg/mL');
  const [importError, setImportError] = useState<string | null>(null);
  const [designUnit, setDesignUnit] = useState('mouse');
  const [designRelation, setDesignRelation] = useState<'nested' | 'crossed'>('nested');
  const [designConfirmed, setDesignConfirmed] = useState(false);

  const summary = useMemo(() => summarizePlate(plate), [plate]);
  const canonical = useMemo(() => attempt(() => plateToJson(plate)), [plate]);
  const designResult = useMemo(
    () =>
      designConfirmed
        ? attempt(() =>
            exportPlateDesign(plate, {
              experimentalUnit: designUnit,
              unitVsCondition: designRelation,
              confirmedByUser: true,
            }),
          )
        : null,
    [plate, designConfirmed, designUnit, designRelation],
  );

  const applySelection = () => {
    if (selected.size === 0) return;
    const dil = dilutionFactor.trim() === '' ? null : Number(dilutionFactor);
    const conc = concentration.trim() === '' ? null : Number(concentration);
    const next = assignWells(plate, selected, {
      role,
      unitId: role === 'sample' || role === 'control_pos' || role === 'control_neg' ? unitId.trim() || null : null,
      condition: role === 'empty' ? null : condition.trim() || null,
      dilutionFactor: role === 'sample' || role === 'control_pos' || role === 'control_neg' ? dil : null,
      replicateGroup: role === 'empty' ? null : replicateGroup.trim() || null,
      concentration: role === 'standard' || (role === 'control_pos' && conc !== null) ? conc : null,
      concentrationUnit: role === 'standard' || (role === 'control_pos' && conc !== null) ? concentrationUnit.trim() || null : null,
    });
    setPlate(next);
  };

  const changeFormat = (value: '24' | '96' | '384') => {
    const fmt = Number(value) as PlateFormat;
    setPlate(createPlate(plate.plateId, plate.label, fmt));
    setSelected(new Set(['A1']));
  };

  return (
    <Shell
      title="Plate Layout Designer"
      purpose="Design 24-, 96-, or 384-well plates with explicit biological units and replicate groups, exporting canonical osi.plate/1 and osi-handoff-v2 envelopes."
    >
      <Section title="1. Plate metadata & import">
        <div className="fields">
          <Field label="Plate ID" hint="Letters, digits, _ or -">
            <input value={plate.plateId} onChange={(e) => setPlate({ ...plate, plateId: e.target.value })} />
          </Field>
          <Field label="Label">
            <input value={plate.label} onChange={(e) => setPlate({ ...plate, label: e.target.value })} />
          </Field>
          <Choice label="Format" value={String(plate.format) as '24' | '96' | '384'} options={FORMAT_OPTIONS} onChange={changeFormat} />
          <OpenFile
            label="Import osi.plate/1 JSON or CSV"
            accept=".json,.csv,application/json,text/csv"
            onText={(text, name) => {
              const res = attempt(() =>
                name.toLowerCase().endsWith('.csv')
                  ? plateFromCsv(text, { plateId: plate.plateId, label: plate.label, format: plate.format })
                  : plateFromJson(text),
              );
              setImportError(res.error);
              if (res.value) {
                setPlate(res.value);
                setSelected(new Set(['A1']));
              }
            }}
          />
        </div>
        <Problem>{importError}</Problem>
      </Section>

      <Section title="2. Assign wells">
        <PlateGrid plate={plate} selected={selected} onSelect={setSelected} />
        <PlateLegend />
        <div className="fields">
          <Choice label="Well role" value={role} options={ROLE_OPTIONS} onChange={setRole} />
          {(role === 'sample' || role === 'control_pos' || role === 'control_neg') && (
            <Field label="Biological unit (unitId)" hint="Animal, donor, or independent culture">
              <input value={unitId} onChange={(e) => setUnitId(e.target.value)} />
            </Field>
          )}
          {role !== 'empty' && (
            <Field label="Condition">
              <input value={condition} onChange={(e) => setCondition(e.target.value)} />
            </Field>
          )}
          {(role === 'sample' || role === 'control_pos' || role === 'control_neg') && (
            <NumberField label="Dilution factor" hint="1 for undiluted" value={dilutionFactor} onChange={setDilutionFactor} />
          )}
          {role !== 'empty' && (
            <Field label="Replicate group">
              <input value={replicateGroup} onChange={(e) => setReplicateGroup(e.target.value)} />
            </Field>
          )}
          {(role === 'standard' || role === 'control_pos') && (
            <>
              <NumberField label="Concentration" value={concentration} onChange={setConcentration} />
              <Field label="Concentration unit">
                <input value={concentrationUnit} onChange={(e) => setConcentrationUnit(e.target.value)} />
              </Field>
            </>
          )}
        </div>
        <div className="actions">
          <button type="button" className="primary" onClick={applySelection}>
            Assign {selected.size} selected well{selected.size === 1 ? '' : 's'}
          </button>
          <button type="button" onClick={() => setPlate(clearWells(plate, selected))}>
            Clear selected
          </button>
        </div>
      </Section>

      <Section title="3. Validation & QC">
        <Checks checks={summary.checks} />
        {summary.issues.length > 0 && (
          <Table
            caption="Schema & biological-unit issues"
            head={['Location', 'Problem']}
            rows={summary.issues.slice(0, 20).map((issue) => [issue.at, issue.message])}
          />
        )}
      </Section>

      <Section title="4. Export & downstream handoff">
        {canonical.value ? (
          <>
            <div className="actions">
              <SaveFile name={`${plate.plateId}.osi-plate.json`} text={`${canonical.value}\n`} type={PLATE_MIME}>
                Save osi.plate/1 JSON
              </SaveFile>
              <SaveFile name={`${plate.plateId}.csv`} text={plateToCsv(plate)} type="text/csv">
                Save CSV
              </SaveFile>
            </div>
            <HandoffPanel
              targets={DOWNSTREAM_TARGETS}
              request={{
                fromApp: 'plate-layout-designer',
                payloadContract: 'osi.plate/1',
                mimeType: PLATE_MIME,
                fileName: `${plate.plateId}.osi-plate.json`,
                label: plate.label,
                payload: canonical.value,
              }}
            />
          </>
        ) : (
          <Problem>{canonical.error}</Problem>
        )}
      </Section>

      <Section title="5. Confirm study design (design.v1)">
        <div className="fields">
          <Field label="Experimental unit">
            <input value={designUnit} onChange={(e) => setDesignUnit(e.target.value)} />
          </Field>
          <Choice
            label="Unit vs condition"
            value={designRelation}
            options={{ nested: 'Nested (each unit in one condition)', crossed: 'Crossed (same unit across conditions)' }}
            onChange={setDesignRelation}
          />
          <Field label="Confirmation">
            <input type="checkbox" checked={designConfirmed} onChange={(e) => setDesignConfirmed(e.target.checked)} />
          </Field>
        </div>
        {designResult?.value && (
          <SaveFile name={`${plate.plateId}.design.v1.json`} text={`${JSON.stringify(designResult.value, null, 2)}\n`}>
            Save design.v1 ({designResult.value.samples.length} wells)
          </SaveFile>
        )}
        <Problem>{designResult?.error}</Problem>
      </Section>
    </Shell>
  );
}
