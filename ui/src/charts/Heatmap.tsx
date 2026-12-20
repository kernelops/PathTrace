import { scaleQuantize } from "d3-scale";
import { max } from "d3-array";

export interface HeatCell {
  row: string;
  column: string;
  value: number;
}

/**
 * A grid of counts shaded in six steps (d3-scale picks the step). It is an HTML grid, not SVG, so each
 * cell's colour and text can be read back from the page. Cells are buttons when `onSelect` is given.
 */
export function Heatmap({
  rows,
  columns,
  cells,
  unit,
  ariaLabel,
  onSelect,
  columnColors,
}: {
  rows: string[];
  columns: string[];
  cells: HeatCell[];
  unit: string;
  ariaLabel: string;
  onSelect?: (row: string, column: string) => void;
  /** A swatch colour per column header, for example the severity colours. */
  columnColors?: Record<string, string>;
}) {
  const lookup = new Map(cells.map((cell) => [`${cell.row}\u0000${cell.column}`, cell.value]));
  const top = max(cells, (cell) => cell.value) ?? 0;
  // Steps 1 to 5 share the range 1..top; zero is always step 0.
  const step = scaleQuantize<number>()
    .domain([1, Math.max(top, 2)])
    .range([1, 2, 3, 4, 5]);
  return (
    <div
      className="heatmap"
      role="table"
      aria-label={ariaLabel}
      data-chart="heatmap"
      style={{ gridTemplateColumns: `minmax(8rem, max-content) repeat(${columns.length}, minmax(4.5rem, 1fr))` }}
    >
      <div className="heat-corner" role="columnheader" />
      {columns.map((column) => (
        <div key={column} className="heat-colhead" role="columnheader">
          {columnColors?.[column] && <span className="swatch" style={{ background: columnColors[column] }} aria-hidden="true" />}
          {column}
        </div>
      ))}
      {rows.map((row) => (
        <HeatRow key={row} row={row} columns={columns} lookup={lookup} step={step} unit={unit} onSelect={onSelect} />
      ))}
    </div>
  );
}

function HeatRow({
  row,
  columns,
  lookup,
  step,
  unit,
  onSelect,
}: {
  row: string;
  columns: string[];
  lookup: Map<string, number>;
  step: (value: number) => number;
  unit: string;
  onSelect?: (row: string, column: string) => void;
}) {
  return (
    <>
      <div className="heat-rowhead" role="rowheader" title={row}>
        {row}
      </div>
      {columns.map((column) => {
        const value = lookup.get(`${row}\u0000${column}`) ?? 0;
        const level = value === 0 ? 0 : step(value);
        const style = { background: `var(--heat-${level})`, color: `var(--heat-${level}-text)` };
        const title = `${row}, ${column}: ${value} ${unit}`;
        return onSelect ? (
          <button
            key={column}
            type="button"
            className="heat-cell"
            style={style}
            title={title}
            aria-label={title}
            onClick={() => onSelect(row, column)}
            data-heat={level}
            data-value={value}
          >
            {value === 0 ? "" : value}
          </button>
        ) : (
          <div key={column} className="heat-cell" style={style} title={title} role="cell" data-heat={level} data-value={value}>
            {value === 0 ? "" : value}
          </div>
        );
      })}
    </>
  );
}
