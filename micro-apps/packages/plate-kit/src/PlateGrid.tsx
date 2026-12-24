import { useRef, useState, type KeyboardEvent } from 'react';
import { ROLE_STYLE } from './colors.ts';
import { rectangle } from './edit.ts';
import { PLATE_FORMATS, parseWell, wellName, type PlateDocument, type PlateWell } from './schema.ts';

export interface PlateGridProps {
  plate: PlateDocument;
  selected?: ReadonlySet<string>;
  /** Without this the grid is a read-only map. */
  onSelect?: (wells: Set<string>) => void;
}

function describe(w: PlateWell): string {
  const parts = [w.well, ROLE_STYLE[w.role].label.toLowerCase()];
  if (w.replicateGroup) parts.push(w.replicateGroup);
  if (w.condition) parts.push(w.condition);
  if (w.concentration !== null) parts.push(`${w.concentration} ${w.concentrationUnit}`);
  if (w.dilutionFactor !== null && w.dilutionFactor !== 1) parts.push(`1:${w.dilutionFactor}`);
  return parts.join(', ');
}

/** Drag, or hold Shift and use the arrow keys, to choose a block. One well at a time is in the tab order. */
export function PlateGrid({ plate, selected = new Set(), onSelect }: PlateGridProps) {
  const { rows, cols } = PLATE_FORMATS[plate.format];
  const [focus, setFocus] = useState('A1');
  const anchor = useRef('A1');
  const dragging = useRef(false);
  const root = useRef<HTMLDivElement>(null);

  const extend = (well: string) => onSelect?.(new Set(rectangle(anchor.current, well, plate.format)));
  const start = (well: string) => {
    anchor.current = well;
    onSelect?.(new Set([well]));
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const step = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] }[e.key];
    const at = parseWell(focus, plate.format);
    if (!step || !at) return;
    e.preventDefault();
    const row = Math.min(rows - 1, Math.max(0, at.row + step[0]!));
    const col = Math.min(cols - 1, Math.max(0, at.col + step[1]!));
    const next = wellName(row, col);
    setFocus(next);
    if (e.shiftKey) extend(next);
    else start(next);
    root.current?.querySelector<HTMLElement>(`[data-well="${next}"]`)?.focus();
  };

  return (
    <div
      ref={root}
      className={`plate plate-${plate.format}`}
      role="grid"
      aria-label={`${plate.format}-well plate ${plate.label}`}
      aria-multiselectable={onSelect ? true : undefined}
      aria-readonly={!onSelect}
      style={{ gridTemplateColumns: `1.6em repeat(${cols}, minmax(0, 1fr))` }}
      onKeyDown={onKeyDown}
      onPointerUp={() => (dragging.current = false)}
      onPointerLeave={() => (dragging.current = false)}
    >
      <div role="row" className="plate-row">
        <span />
        {Array.from({ length: cols }, (_, c) => (
          <span key={c} role="columnheader" className="plate-head">{c + 1}</span>
        ))}
      </div>
      {Array.from({ length: rows }, (_, r) => (
        <div key={r} role="row" className="plate-row">
          <span role="rowheader" className="plate-head">{wellName(r, 0)[0]}</span>
          {plate.wells.slice(r * cols, (r + 1) * cols).map((w) => {
            const { color, mark } = ROLE_STYLE[w.role];
            return (
              <button
                key={w.well}
                type="button"
                role="gridcell"
                data-well={w.well}
                className="plate-well"
                aria-label={describe(w)}
                aria-selected={onSelect ? selected.has(w.well) : undefined}
                title={describe(w)}
                tabIndex={w.well === focus ? 0 : -1}
                style={color ? { backgroundColor: color, borderColor: color } : undefined}
                onPointerDown={(e) => {
                  e.currentTarget.releasePointerCapture?.(e.pointerId);
                  dragging.current = true;
                  setFocus(w.well);
                  if (e.shiftKey) extend(w.well);
                  else start(w.well);
                }}
                onPointerEnter={() => dragging.current && extend(w.well)}
                onClick={(e) => e.detail === 0 && start(w.well)}
              >
                {mark}
              </button>
            );
          })}
        </div>
      ))}
    </div>
  );
}

export function PlateLegend() {
  return (
    <ul className="plate-legend">
      {Object.entries(ROLE_STYLE).filter(([, s]) => s.color).map(([role, s]) => (
        <li key={role}>
          <span className="plate-swatch" style={{ backgroundColor: s.color! }} aria-hidden="true">{s.mark}</span>
          {s.label}
        </li>
      ))}
    </ul>
  );
}
