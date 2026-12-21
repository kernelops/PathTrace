import type { MitreSource } from "../api/types";

export interface SourceMeta {
  id: MitreSource;
  label: string;
  /** One letter on the marker, so the marker does not depend on its colour. */
  letter: string;
  /** Where the evidence comes from. */
  help: string;
}

/** The seven kinds of evidence a technique can have, in the order the markers are drawn. */
export const SOURCE_META: SourceMeta[] = [
  { id: "rules", label: "Detection rule", letter: "D", help: "A rule in rules/detections names the technique (as its technique or in `also`)." },
  { id: "response", label: "Response action", letter: "A", help: "The technique's rule has a remediation Lambda that can act on it." },
  { id: "planted", label: "Planted attack path", letter: "P", help: "One of the lab attack paths P1 to P12 uses the technique." },
  { id: "checks", label: "Posture check", letter: "C", help: "A posture check (C01 to C25) maps to the technique." },
  { id: "graph", label: "Graph rule", letter: "G", help: "An escalation rule or an edge rule of the attack graph maps to the technique." },
  { id: "runs", label: "Run seen", letter: "R", help: "A response run in the workspace came from a rule with this technique." },
  { id: "alerts", label: "Alert seen", letter: "L", help: "An alert on this scan's events carries the technique." },
];

export const SOURCE_LABEL: Record<string, string> = Object.fromEntries(SOURCE_META.map((item) => [item.id, item.label]));

/** Small squares with a letter, one for each kind of evidence the technique has. */
export function SourceMarkers({ sources }: { sources: readonly string[] }) {
  if (sources.length === 0) return <span className="mx-markers mx-markers-none" data-markers="">no source</span>;
  return (
    <span className="mx-markers" data-markers={sources.join(",")}>
      {SOURCE_META.filter((item) => sources.includes(item.id)).map((item) => (
        <span key={item.id} className="mx-mark" data-source={item.id} title={`${item.label}: ${item.help}`} aria-label={item.label}>
          {item.letter}
        </span>
      ))}
    </span>
  );
}
