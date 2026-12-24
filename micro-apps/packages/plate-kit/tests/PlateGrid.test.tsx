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

    const legendItems = container.querySelectorAll('.plate-legend li');
    expect(legendItems.length).toBe(5);

    await act(async () => {
      root.unmount();
    });
    container.remove();
  });
});
