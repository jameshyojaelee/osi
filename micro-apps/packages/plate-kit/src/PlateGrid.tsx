import { useRef, useState, type KeyboardEvent } from 'react';
import { ROLE_STYLE } from './colors.ts';
import { parseWellSelection, rectangle } from './edit.ts';
import { allWells, PLATE_FORMATS, parseWell, wellName, type PlateDocument, type PlateWell } from './schema.ts';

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

/** Drag, use arrow/Home/End/PageUp/PageDown keys (with Shift to extend), or jump to a coordinate/range. */
export function PlateGrid({ plate, selected = new Set(), onSelect }: PlateGridProps) {
  const { rows, cols } = PLATE_FORMATS[plate.format];
  const [focus, setFocus] = useState('A1');
  const [jumpText, setJumpText] = useState('');
  const [jumpError, setJumpError] = useState<string | null>(null);
  const anchor = useRef('A1');
  const dragging = useRef(false);
  const root = useRef<HTMLDivElement>(null);

  const activeFocus = parseWell(focus, plate.format)?.well ?? 'A1';

  const focusButton = (well: string) => {
    setFocus(well);
    root.current?.querySelector<HTMLElement>(`[data-well="${well}"]`)?.focus();
  };

  const extend = (well: string) => onSelect?.(new Set(rectangle(anchor.current, well, plate.format)));
  const start = (well: string) => {
    anchor.current = well;
    onSelect?.(new Set([well]));
  };

  const applyJump = () => {
    if (!onSelect) return;
    try {
      const nextSet = parseWellSelection(jumpText, plate.format);
      const first = [...nextSet][0]!;
      anchor.current = first;
      setJumpError(null);
      onSelect(nextSet);
      focusButton(first);
    } catch (err) {
      setJumpError(err instanceof Error ? err.message : String(err));
    }
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const at = parseWell(activeFocus, plate.format);
    if (!at) return;

    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'a' && onSelect) {
      e.preventDefault();
      onSelect(new Set(allWells(plate.format)));
      return;
    }

    if ((e.key === ' ' || e.key === 'Enter') && onSelect) {
      e.preventDefault();
      if (e.metaKey || e.ctrlKey) {
        const toggled = new Set(selected);
        if (toggled.has(at.well)) toggled.delete(at.well);
        else toggled.add(at.well);
        onSelect(toggled);
      } else if (e.shiftKey) {
        extend(at.well);
      } else {
        start(at.well);
      }
      return;
    }

    let nextRow = at.row;
    let nextCol = at.col;
    if (e.key === 'ArrowUp') nextRow = Math.max(0, at.row - 1);
    else if (e.key === 'ArrowDown') nextRow = Math.min(rows - 1, at.row + 1);
    else if (e.key === 'ArrowLeft') nextCol = Math.max(0, at.col - 1);
    else if (e.key === 'ArrowRight') nextCol = Math.min(cols - 1, at.col + 1);
    else if (e.key === 'Home') {
      nextCol = 0;
      if (e.ctrlKey || e.metaKey) nextRow = 0;
    } else if (e.key === 'End') {
      nextCol = cols - 1;
      if (e.ctrlKey || e.metaKey) nextRow = rows - 1;
    } else if (e.key === 'PageUp') {
      nextRow = 0;
    } else if (e.key === 'PageDown') {
      nextRow = rows - 1;
    } else {
      return;
    }

    e.preventDefault();
    const next = wellName(nextRow, nextCol);
    focusButton(next);
    if (e.shiftKey) extend(next);
    else start(next);
  };

  return (
    <div className="plate-container">
      {onSelect && (
        <div className="plate-jump">
          <input
            aria-label="Select well or range"
            placeholder={`Well or range (e.g. A1 or A1:${wellName(Math.min(1, rows - 1), Math.min(5, cols - 1))})`}
            value={jumpText}
            onChange={(e) => {
              setJumpText(e.target.value);
              if (jumpError) setJumpError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                applyJump();
              }
            }}
          />
          <button type="button" onClick={applyJump}>Select range</button>
          {jumpError && <p className="problem" role="alert">{jumpError}</p>}
        </div>
      )}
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
                  tabIndex={w.well === activeFocus ? 0 : -1}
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
