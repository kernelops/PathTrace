import { useMemo } from "react";
import type { MitreAnswer, MitreTechniqueRow } from "../api/types";
import { Text } from "../components/Text";
import { formatNumber } from "../lib/format";
import { SourceMarkers } from "./sources";

export interface MatrixFilters {
  q: string;
  source: string;
  cover: string;
  assume: string;
  tactic: string;
}

export const NO_FILTERS: MatrixFilters = { q: "", source: "", cover: "", assume: "", tactic: "" };

export function matches(t: MitreTechniqueRow, filters: MatrixFilters): boolean {
  const q = filters.q.trim().toLowerCase();
  if (q && !`${t.id} ${t.name} ${t.tactics.join(" ")}`.toLowerCase().includes(q)) return false;
  // a parent kept only for its sub-techniques is no IaaS technique: it has no evidence to filter by and is no gap
  if (!t.in_iaas && (filters.source || filters.cover || filters.assume)) return false;
  if (filters.source === "none") {
    if (t.covered) return false;
  } else if (filters.source && !t.sources.includes(filters.source as MitreTechniqueRow["sources"][number])) return false;
  if (filters.cover === "covered" && !t.covered) return false;
  if (filters.cover === "gap" && t.covered) return false;
  if (filters.assume === "assumption" && !(t.covered && t.assumption_only)) return false;
  if (filters.assume === "sourced" && !(t.covered && !t.assumption_only)) return false;
  return true;
}

export const filtersActive = (filters: MatrixFilters): boolean => Object.values(filters).some((value) => value !== "");

function Cell({
  t,
  tactic,
  child,
  selected,
  expandable,
  open,
  onToggle,
  onOpen,
  dim,
  childCovered,
  childTotal,
}: {
  t: MitreTechniqueRow;
  tactic: string;
  child: boolean;
  selected: boolean;
  expandable: number;
  open: boolean;
  onToggle: () => void;
  onOpen: (id: string) => void;
  dim: boolean;
  /** How many of the sub-techniques of this cell have evidence (for the note under a parent). */
  childCovered?: number;
  childTotal?: number;
}) {
  const state = !t.in_iaas ? "parent" : t.covered ? (t.assumption_only ? "assumption" : "covered") : "gap";
  return (
    <div
      className={`mx-cell${child ? " mx-child" : ""}`}
      data-technique-cell={t.id}
      data-tactic={tactic}
      data-state={state}
      data-covered={t.covered ? "true" : "false"}
      data-assumption-only={t.assumption_only ? "true" : "false"}
      data-in-iaas={t.in_iaas ? "true" : "false"}
      data-sources={t.sources.join(",")}
      data-selected={selected ? "true" : "false"}
      data-dim={dim ? "true" : "false"}
    >
      <button type="button" className="mx-main" onClick={() => onOpen(t.id)} aria-label={`${t.id} ${t.name}`} aria-current={selected ? "true" : undefined}>
        <span className="mx-id">{t.id}</span>
        <span className="mx-name">
          <Text value={t.name} />
        </span>
      </button>
      {t.sources.length > 0 && <SourceMarkers sources={t.sources} />}
      {!t.in_iaas && <span className="mx-note">parent only, not an IaaS technique</span>}
      {expandable > 0 && (childCovered ?? 0) > 0 && !t.covered && (
        <span className="mx-note" data-note="children">
          {childCovered} of {childTotal} sub-technique{childTotal === 1 ? "" : "s"} {childCovered === 1 ? "has" : "have"} evidence
        </span>
      )}
      {t.assumption_only && (
        <span className="mx-note" data-note="assumption">
          assumption only
        </span>
      )}
      {expandable > 0 && (
        <button type="button" className="mx-expand" aria-expanded={open} onClick={onToggle} data-expand={t.id}>
          {open ? "Hide" : "Show"} {expandable} sub-technique{expandable === 1 ? "" : "s"}
        </button>
      )}
    </div>
  );
}

/**
 * One column for each tactic that has IaaS techniques, one cell for each technique, and the sub-techniques
 * under their parent when it is opened. A cell is filled when the technique has evidence (a detection rule, a
 * response action, a planted path, a posture check, a graph rule, a run or an alert) and says which.
 */
export function Matrix({
  data,
  filters,
  expanded,
  expandAll,
  onToggle,
  selected,
  onOpen,
}: {
  data: MitreAnswer;
  filters: MatrixFilters;
  expanded: ReadonlySet<string>;
  expandAll: boolean;
  onToggle: (id: string) => void;
  selected: string | null;
  onOpen: (id: string) => void;
}) {
  const byId = useMemo(() => new Map(data.techniques.map((t) => [t.id, t])), [data.techniques]);
  const tactics = useMemo(() => new Map(data.tactics.map((t) => [t.shortname, t])), [data.tactics]);
  const active = filtersActive(filters);
  const columns = data.matrix.filter((column) => column.techniques.length > 0 && (!filters.tactic || column.tactic === filters.tactic));
  return (
    <div className="mx-scroll" data-matrix="true" data-columns={columns.length} role="group" aria-label="ATT&CK matrix">
      <div className="mx-grid" style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(11.5rem, 1fr))` }}>
        {columns.map((column) => {
          const tactic = tactics.get(column.tactic);
          const rows = column.techniques
            .map((entry) => {
              const t = byId.get(entry.id);
              if (!t) return null;
              const children = entry.children.map((id) => byId.get(id)).filter((c): c is MitreTechniqueRow => c !== undefined);
              const own = matches(t, filters);
              const matchingChildren = children.filter((c) => matches(c, filters));
              if (active && !own && matchingChildren.length === 0) return null;
              return { t, children, own, matchingChildren };
            })
            .filter((row): row is NonNullable<typeof row> => row !== null);
          return (
            <section key={column.tactic} className="mx-col" data-tactic-column={column.tactic} aria-label={tactic?.name ?? column.tactic}>
              <header className="mx-head">
                <h3>
                  <Text value={tactic?.name ?? column.tactic} />
                </h3>
                <span className="mx-tid">{tactic?.id}</span>
                <span className="mx-cover" data-coverage={column.tactic}>
                  {tactic ? `${tactic.covered} of ${tactic.iaas} covered` : ""}
                </span>
                <span className="mx-bar" role="img" aria-label={`${tactic?.percent ?? 0} percent covered`} data-coverage-bar={column.tactic} data-percent={tactic?.percent ?? 0}>
                  <span className="mx-bar-fill" style={{ width: `${tactic?.percent ?? 0}%` }} />
                </span>
              </header>
              <div className="mx-cells">
                {rows.map(({ t, children, own, matchingChildren }) => {
                  const shown = active ? matchingChildren : children;
                  const open = expandAll || expanded.has(t.id) || (active && matchingChildren.length > 0);
                  return (
                    <div key={t.id} className="mx-group">
                      <Cell
                        t={t}
                        tactic={column.tactic}
                        child={false}
                        selected={selected === t.id}
                        expandable={shown.length}
                        open={open}
                        onToggle={() => onToggle(t.id)}
                        onOpen={onOpen}
                        dim={active && !own}
                        childCovered={children.filter((c) => c.covered).length}
                        childTotal={children.length}
                      />
                      {open &&
                        shown.map((c) => (
                          <Cell key={c.id} t={c} tactic={column.tactic} child selected={selected === c.id} expandable={0} open={false} onToggle={() => undefined} onOpen={onOpen} dim={false} />
                        ))}
                    </div>
                  );
                })}
                {rows.length === 0 && <p className="mx-none">No technique matches.</p>}
              </div>
            </section>
          );
        })}
      </div>
      {data.empty_tactics.length > 0 && !filters.tactic && (
        <p className="mx-empty-note" data-note="empty-tactics">
          {data.empty_tactics.length} tactics have no IaaS technique and are left out: {data.empty_tactics.map((t) => t.name).join(", ")}.
        </p>
      )}
    </div>
  );
}

/** How many technique cells the matrix would draw with every parent opened and no filter (the page's own count). */
export function cellCount(data: MitreAnswer): number {
  return data.matrix.filter((c) => c.techniques.length > 0).reduce((sum, column) => sum + column.techniques.length + column.techniques.reduce((n, t) => n + t.children.length, 0), 0);
}

export function formatCells(shown: number, total: number): string {
  return `${formatNumber(shown)} of ${formatNumber(total)} cells`;
}
