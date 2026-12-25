// @vitest-environment happy-dom
import { createElement, act } from 'react';
import { createRoot } from 'react-dom/client';
import { describe, expect, it, vi } from 'vitest';
import { assignWells, createPlate } from '../src/index.ts';
import { PlateGrid, PlateLegend } from '../src/PlateGrid.tsx';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

describe('PlateGrid React component', () => {
  it('renders a 24-well grid with role marks and legend, and supports selection', async () => {
    let plate = createPlate('GRID_1', 'Test Grid', 24);
    plate = assignWells(plate, ['A1'], {
      role: 'sample',
      unitId: 'U1',
      condition: 'Ctrl',
      dilutionFactor: 1,
      replicateGroup: 'G1',
      concentration: null,
      concentrationUnit: null,
    });
    const onSelect = vi.fn();
    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    await act(async () => {
      root.render(
        createElement('div', null,
          createElement(PlateGrid, { plate, selected: new Set(['A1']), onSelect }),
          createElement(PlateLegend),
        ),
      );
    });

    const cells = container.querySelectorAll('[role="gridcell"]');
    expect(cells).toHaveLength(24);
    const a1 = container.querySelector('[data-well="A1"]') as HTMLButtonElement;
    expect(a1.textContent).toBe('S');
    expect(a1.getAttribute('aria-selected')).toBe('true');

    await act(async () => {
      a1.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', shiftKey: true, bubbles: true }));
    });
    expect(onSelect).toHaveBeenCalledWith(new Set(['A1', 'A2']));

    // End jumps to last column of row A (A6 on 24-well)
    await act(async () => {
      a1.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    });
    expect(onSelect).toHaveBeenLastCalledWith(new Set(['A6']));

    // Ctrl+End jumps to bottom-right well (D6 on 24-well)
    await act(async () => {
      a1.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', ctrlKey: true, bubbles: true }));
    });
    expect(onSelect).toHaveBeenLastCalledWith(new Set(['D6']));

    // Ctrl+A selects all 24 wells
    await act(async () => {
      a1.dispatchEvent(new KeyboardEvent('keydown', { key: 'a', ctrlKey: true, bubbles: true }));
    });
    expect((onSelect.mock.calls.at(-1)?.[0] as Set<string>).size).toBe(24);

    // Range jump bar selects rectangular ranges and surfaces crisp alerts on malformed well coordinates
    const rangeInput = container.querySelector('input[aria-label="Select well or range"]') as HTMLInputElement;
    expect(rangeInput).toBeTruthy();

    const setNativeValue = (el: HTMLInputElement, val: string) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      setter?.call(el, val);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    };

    await act(async () => {
      setNativeValue(rangeInput, 'A1:B3, D6');
      rangeInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    });
    expect(onSelect).toHaveBeenLastCalledWith(new Set(['A1', 'A2', 'A3', 'B1', 'B2', 'B3', 'D6']));
    expect(container.querySelector('[role="alert"]')).toBeNull();

    await act(async () => {
      setNativeValue(rangeInput, '1A');
      rangeInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    });
    const alert1 = container.querySelector('[role="alert"]');
    expect(alert1?.textContent).toContain('did you mean "A1"');

    await act(async () => {
      setNativeValue(rangeInput, 'H12');
      rangeInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    });
    const alert2 = container.querySelector('[role="alert"]');
    expect(alert2?.textContent).toContain('24-well plates span A1–D6');

    const legendItems = container.querySelectorAll('.plate-legend li');
    expect(legendItems.length).toBe(5);

    await act(async () => {
      root.unmount();
    });
    container.remove();
  });
});
