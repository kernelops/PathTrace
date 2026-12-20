import type { ReactNode } from "react";
import { Link } from "react-router";
import type { Technique } from "../api/types";
import { useScan } from "../app/ScanContext";
import { dash, titleCase } from "../lib/format";
import { Text } from "./Text";
import { Tip } from "./Tip";

export type Tone = "critical" | "high" | "medium" | "low" | "info" | "ok" | "warn" | "err" | "note" | "muted";

export function Badge({ tone = "muted", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {children}
    </span>
  );
}

const SEVERITY_TONES: Record<string, Tone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
};

export function SeverityBadge({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-empty">{dash}</span>;
  return <Badge tone={SEVERITY_TONES[value] ?? "muted"}>{value}</Badge>;
}

/** A path's score band uses the same four colours as a finding's severity. */
export function BandBadge({ value }: { value: string | null | undefined }) {
  return <SeverityBadge value={value} />;
}

const STATUS_TONES: Record<string, Tone> = {
  open: "warn",
  pass: "ok",
  finding: "err",
  skipped: "muted",
  done: "ok",
  failed: "err",
  denied: "muted",
  awaiting_approval: "warn",
  auto: "note",
  human: "warn",
  record: "muted",
  core: "note",
  extended: "muted",
  regional: "muted",
  global: "note",
};

export function StatusBadge({ value, label }: { value: string | null | undefined; label?: string }) {
  if (!value) return <span className="text-empty">{dash}</span>;
  return <Badge tone={STATUS_TONES[value] ?? "muted"}>{label ?? titleCase(value)}</Badge>;
}

export function BoolBadge({ value, yes = "yes", no = "no" }: { value: boolean; yes?: string; no?: string }) {
  return <Badge tone={value ? "warn" : "muted"}>{value ? yes : no}</Badge>;
}

const SOURCE_NAMES: Record<string, string> = {
  rule: "a detection rule in this project",
  script: "an attack script in this project",
  "attack-text": "MITRE's own description of the technique",
  judgement: "a judgement call",
};

/** An ATT&CK technique as a chip: id, a marker when the mapping is an assumption, and the basis on hover. */
export function MitreChip({ technique }: { technique: Pick<Technique, "id"> & Partial<Technique> }) {
  const { link } = useScan();
  const tip = (
    <>
      <strong className="tip-title">
        <Text value={technique.id} /> <Text value={technique.name ?? ""} />
      </strong>
      {technique.tactics && technique.tactics.length > 0 && (
        <span className="tip-line">Tactics: {technique.tactics.join(", ")}</span>
      )}
      {technique.source && (
        <span className="tip-line">
          Source: {SOURCE_NAMES[technique.source] ?? technique.source}
          {technique.assumption ? " (assumption)" : ""}
        </span>
      )}
      {technique.assumption && technique.reason && <span className="tip-line">Why: {technique.reason}</span>}
      {technique.basis && <span className="tip-line">Basis: {technique.basis}</span>}
    </>
  );
  return (
    <Tip content={tip} className="chip-wrap">
      <Link
        to={link(`/mitre/${encodeURIComponent(technique.id)}`)}
        className={`chip chip-mitre${technique.assumption ? " chip-assumption" : ""}`}
        data-technique={technique.id}
        data-assumption={technique.assumption ? "true" : "false"}
        onClick={(event) => event.stopPropagation()}
      >
        <span>{technique.id}</span>
        {technique.assumption && (
          <span className="chip-mark" aria-label="assumption">
            ?
          </span>
        )}
      </Link>
    </Tip>
  );
}

export function MitreChips({ techniques, empty = dash }: { techniques: Technique[] | undefined; empty?: string }) {
  if (!techniques || techniques.length === 0) return <span className="text-empty">{empty}</span>;
  return (
    <span className="chips">
      {techniques.map((technique) => (
        <MitreChip key={technique.id} technique={technique} />
      ))}
    </span>
  );
}
