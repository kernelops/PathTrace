import { useMemo, useState, type KeyboardEvent, type ReactNode } from "react";
import { downloadText, toCsv } from "../lib/csv";
import { asText, formatNumber } from "../lib/format";
import { Icon } from "./Icon";
import { Menu, SearchBox } from "./controls";

export interface Column<R> {
  id: string;
  header: string;
  /** The raw value: used to sort, filter, search and export. */
  accessor: (row: R) => unknown;
  /** How the cell looks. Default: the value as text. */
  cell?: (row: R) => ReactNode;
  /** text (default), number or date compare as their kind; enum gets a drop-down filter. */
  kind?: "text" | "number" | "date" | "enum";
  align?: "left" | "right";
  /** Starts hidden; the Columns menu turns it on. */
  hidden?: boolean;
  /** CSS width hint such as "12rem". */
  width?: string;
  /** Sort key when the raw value does not sort the way people read it (severity). */
  sortValue?: (row: R) => number | string;
  /** What the export holds when it differs from the raw value. */
  exportValue?: (row: R) => unknown;
  help?: string;
}

interface Sort {
  column: string;
  dir: "asc" | "desc";
}

export interface DataTableProps<R> {
  id: string;
  label: string;
  rows: R[];
  columns: Column<R>[];
  rowKey: (row: R, index: number) => string;
  onRowClick?: (row: R) => void;
  selectedKey?: string | null;
  initialSort?: Sort;
  pageSize?: number;
  emptyText?: string;
  /** Extra controls placed in the toolbar, before the built-in ones. */
  toolbar?: ReactNode;
  exportName?: string;
  maxHeight?: string;
}

const PAGE_SIZES = [10, 25, 50, 100, 0];

function compareValues(a: unknown, b: unknown): number {
  const aEmpty = a === null || a === undefined || a === "";
  const bEmpty = b === null || b === undefined || b === "";
  if (aEmpty || bEmpty) return aEmpty === bEmpty ? 0 : aEmpty ? 1 : -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  if (typeof a === "boolean" && typeof b === "boolean") return Number(a) - Number(b);
  return asText(a).localeCompare(asText(b), undefined, { numeric: true, sensitivity: "base" });
}

/** ">5", "<=3", "=2" on numbers and ISO dates; anything else is a substring match on the text. */
function matches(kind: Column<never>["kind"], value: unknown, query: string): boolean {
  const text = asText(value);
  const trimmed = query.trim();
  if (trimmed === "") return true;
  if (kind === "enum") return text === trimmed;
  const operator = /^(>=|<=|>|<|=)\s*(.+)$/.exec(trimmed);
  if (operator && (kind === "number" || kind === "date")) {
    const [, op, rest] = operator;
    const left: number | string = kind === "number" ? Number(value) : text;
    const right: number | string = kind === "number" ? Number(rest) : (rest ?? "");
    if (kind === "number" && (Number.isNaN(left) || Number.isNaN(right))) return false;
    switch (op) {
      case ">":
        return left > right;
      case ">=":
        return left >= right;
      case "<":
        return left < right;
      case "<=":
        return left <= right;
      default:
        return left === right;
    }
  }
  return text.toLowerCase().includes(trimmed.toLowerCase());
}

export function DataTable<R>({
  id,
  label,
  rows,
  columns,
  rowKey,
  onRowClick,
  selectedKey = null,
  initialSort,
  pageSize = 25,
  emptyText = "No rows match.",
  toolbar,
  exportName,
  maxHeight,
}: DataTableProps<R>) {
  const [search, setSearch] = useState("");
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [showFilters, setShowFilters] = useState(true);
  const [sort, setSort] = useState<Sort | null>(initialSort ?? null);
  const [hidden, setHidden] = useState<Set<string>>(() => new Set(columns.filter((c) => c.hidden).map((c) => c.id)));
  const [size, setSize] = useState(pageSize);
  const [page, setPage] = useState(0);

  const visible = useMemo(() => columns.filter((column) => !hidden.has(column.id)), [columns, hidden]);

  const enumOptions = useMemo(() => {
    const options: Record<string, string[]> = {};
    for (const column of columns) {
      if (column.kind !== "enum") continue;
      const seen = new Set<string>();
      for (const row of rows) {
        const text = asText(column.accessor(row));
        if (text !== "") seen.add(text);
      }
      options[column.id] = [...seen].sort((a, b) => a.localeCompare(b));
    }
    return options;
  }, [columns, rows]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return rows.filter((row) => {
      for (const column of columns) {
        const query = filters[column.id];
        if (query && !matches(column.kind, column.accessor(row), query)) return false;
      }
      if (needle === "") return true;
      return visible.some((column) => asText(column.accessor(row)).toLowerCase().includes(needle));
    });
  }, [rows, columns, filters, search, visible]);

  const sorted = useMemo(() => {
    if (!sort) return filtered;
    const column = columns.find((c) => c.id === sort.column);
    if (!column) return filtered;
    const key = (row: R): unknown => (column.sortValue ? column.sortValue(row) : column.accessor(row));
    const direction = sort.dir === "asc" ? 1 : -1;
    return filtered
      .map((row, index) => ({ row, index }))
      .sort((a, b) => {
        const x = key(a.row);
        const y = key(b.row);
        const xEmpty = x === null || x === undefined || x === "";
        const yEmpty = y === null || y === undefined || y === "";
        if (xEmpty || yEmpty) return xEmpty === yEmpty ? a.index - b.index : xEmpty ? 1 : -1;
        return compareValues(x, y) * direction || a.index - b.index;
      })
      .map((entry) => entry.row);
  }, [filtered, sort, columns]);

  const pages = size === 0 ? 1 : Math.max(1, Math.ceil(sorted.length / size));
  const current = Math.min(page, pages - 1);
  const shown = size === 0 ? sorted : sorted.slice(current * size, current * size + size);
  const first = sorted.length === 0 ? 0 : current * size + 1;
  const last = size === 0 ? sorted.length : Math.min(sorted.length, current * size + size);

  const clickSort = (column: Column<R>) => {
    setPage(0);
    setSort((previous) => {
      if (!previous || previous.column !== column.id) return { column: column.id, dir: "asc" };
      if (previous.dir === "asc") return { column: column.id, dir: "desc" };
      return null;
    });
  };

  const exportRows = () => ({
    header: visible.map((column) => column.header),
    values: sorted.map((row) =>
      visible.map((column) => (column.exportValue ? column.exportValue(row) : column.accessor(row))),
    ),
  });
  const name = exportName ?? id;
  const exportCsv = () => {
    const { header, values } = exportRows();
    downloadText(`${name}.csv`, toCsv(header, values), "text/csv;charset=utf-8");
  };
  const exportJson = () => {
    const { values } = exportRows();
    const objects = values.map((cells) => Object.fromEntries(visible.map((column, i) => [column.id, cells[i]])));
    downloadText(`${name}.json`, `${JSON.stringify(objects, null, 2)}\n`, "application/json");
  };

  const activeFilters = Object.values(filters).filter(Boolean).length + (search ? 1 : 0);
  const onRowKey = (event: KeyboardEvent, row: R) => {
    if (!onRowClick) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onRowClick(row);
    }
  };

  return (
    <div
      className="table-wrap"
      data-table={id}
      data-total={rows.length}
      data-filtered={sorted.length}
      data-shown={shown.length}
    >
      <div className="table-toolbar">
        <SearchBox
          value={search}
          onChange={(value) => {
            setSearch(value);
            setPage(0);
          }}
          label={`Search ${label}`}
          placeholder="Search every column"
        />
        {toolbar}
        <span className="toolbar-gap" />
        <button
          type="button"
          className="btn"
          aria-pressed={showFilters}
          onClick={() => setShowFilters(!showFilters)}
          title="Show or hide the filter row"
        >
          <Icon name="filter" size={16} />
          Filters{activeFilters > 0 ? ` (${activeFilters})` : ""}
        </button>
        <Menu label="Columns" icon="columns" align="right">
          <div className="menu-list" role="group" aria-label="Visible columns">
            {columns.map((column) => (
              <label key={column.id} className="menu-check">
                <input
                  type="checkbox"
                  data-col-toggle={column.id}
                  checked={!hidden.has(column.id)}
                  onChange={() =>
                    setHidden((previous) => {
                      const next = new Set(previous);
                      if (next.has(column.id)) next.delete(column.id);
                      else next.add(column.id);
                      return next;
                    })
                  }
                />
                {column.header}
              </label>
            ))}
          </div>
        </Menu>
        <Menu label="Export" icon="download" align="right">
          <div className="menu-list">
            <button type="button" className="menu-item" onClick={exportCsv}>
              CSV ({formatNumber(sorted.length)} rows)
            </button>
            <button type="button" className="menu-item" onClick={exportJson}>
              JSON ({formatNumber(sorted.length)} rows)
            </button>
          </div>
        </Menu>
      </div>

      <div className="table-scroll" style={maxHeight ? { maxHeight } : undefined} tabIndex={0} aria-label={`${label} table`}>
        <table className="table" aria-label={label} aria-rowcount={sorted.length}>
          <thead>
            <tr>
              {visible.map((column) => {
                const active = sort?.column === column.id;
                return (
                  <th
                    key={column.id}
                    scope="col"
                    className={column.align === "right" ? "num" : ""}
                    style={column.width ? { minWidth: column.width } : undefined}
                    aria-sort={active ? (sort?.dir === "asc" ? "ascending" : "descending") : "none"}
                    data-col={column.id}
                    title={column.help}
                  >
                    <button type="button" className="th-button" onClick={() => clickSort(column)}>
                      <span>{column.header}</span>
                      <span className={`sort-mark${active ? " sort-on" : ""}`} aria-hidden="true">
                        {active ? <Icon name={sort?.dir === "asc" ? "sortUp" : "sortDown"} size={14} /> : <Icon name="sortUp" size={14} />}
                      </span>
                    </button>
                  </th>
                );
              })}
            </tr>
            {showFilters && (
              <tr className="filter-row">
                {visible.map((column) => (
                  <th key={column.id} scope="col" className="filter-cell">
                    {column.kind === "enum" ? (
                      <select
                        aria-label={`Filter ${column.header}`}
                        value={filters[column.id] ?? ""}
                        onChange={(event) => {
                          setFilters({ ...filters, [column.id]: event.target.value });
                          setPage(0);
                        }}
                      >
                        <option value="">All</option>
                        {(enumOptions[column.id] ?? []).map((option) => (
                          <option key={option} value={option}>
                            {option}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        type="text"
                        aria-label={`Filter ${column.header}`}
                        placeholder={column.kind === "number" || column.kind === "date" ? "e.g. >5" : "contains"}
                        value={filters[column.id] ?? ""}
                        onChange={(event) => {
                          setFilters({ ...filters, [column.id]: event.target.value });
                          setPage(0);
                        }}
                      />
                    )}
                  </th>
                ))}
              </tr>
            )}
          </thead>
          <tbody>
            {shown.length === 0 && (
              <tr className="empty-row">
                <td colSpan={Math.max(1, visible.length)}>{emptyText}</td>
              </tr>
            )}
            {shown.map((row, index) => {
              const key = rowKey(row, index);
              const selected = selectedKey !== null && key === selectedKey;
              return (
                <tr
                  key={key}
                  data-row={key}
                  className={`${onRowClick ? "row-click" : ""}${selected ? " row-selected" : ""}`}
                  tabIndex={onRowClick ? 0 : undefined}
                  aria-selected={onRowClick ? selected : undefined}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  onKeyDown={onRowClick ? (event) => onRowKey(event, row) : undefined}
                >
                  {visible.map((column) => (
                    <td key={column.id} className={column.align === "right" ? "num" : ""} data-col={column.id}>
                      {column.cell ? column.cell(row) : <span className="text">{asText(column.accessor(row))}</span>}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="table-foot">
        <span className="table-count" aria-live="polite">
          {sorted.length === 0
            ? "0 rows"
            : `${formatNumber(first)}\u2013${formatNumber(last)} of ${formatNumber(sorted.length)}`}
          {sorted.length !== rows.length ? ` (filtered from ${formatNumber(rows.length)})` : ""}
        </span>
        <span className="toolbar-gap" />
        {activeFilters > 0 && (
          <button
            type="button"
            className="btn btn-small"
            onClick={() => {
              setFilters({});
              setSearch("");
              setPage(0);
            }}
          >
            Clear filters
          </button>
        )}
        <label className="select-filter">
          <span>Rows per page</span>
          <select
            value={size}
            onChange={(event) => {
              setSize(Number(event.target.value));
              setPage(0);
            }}
            aria-label="Rows per page"
          >
            {[...new Set([...PAGE_SIZES, pageSize])]
              .sort((a, b) => (a === 0 ? 1 : b === 0 ? -1 : a - b))
              .map((option) => (
                <option key={option} value={option}>
                  {option === 0 ? "All" : option}
                </option>
              ))}
          </select>
        </label>
        <div className="pager">
          <button type="button" className="btn btn-small" disabled={current === 0} onClick={() => setPage(current - 1)} aria-label="Previous page">
            <Icon name="chevronLeft" size={14} />
          </button>
          <span>
            Page {current + 1} of {pages}
          </span>
          <button
            type="button"
            className="btn btn-small"
            disabled={current >= pages - 1}
            onClick={() => setPage(current + 1)}
            aria-label="Next page"
          >
            <Icon name="chevronRight" size={14} />
          </button>
        </div>
      </div>
    </div>
  );
}
