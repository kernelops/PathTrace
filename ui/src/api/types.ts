// Shapes of the API answers the pages in this stage read. They mirror src/pathtrace/web/payloads; the
// committed answers in ./fixtures are the reference. Later stages add the types for their own pages.

export interface ScanInfo {
  name: string;
  collected_at: string | null;
  region: string | null;
  has_events: boolean;
  has_provenance: boolean;
}

export interface ExecutorInfo {
  enabled: boolean;
  label: string | null;
  mfa_required: boolean;
  confirmation: "mfa" | "patch_id" | null;
  why_disabled: string | null;
  error: string | null;
  env_var: string;
}

export interface Session {
  workspace: string;
  scans: ScanInfo[];
  default_scan: string | null;
  files: Record<string, boolean>;
  problems: string[];
  executor: ExecutorInfo;
  token: string;
  attack: { name: string; version: string; url: string; modified: string };
  server: { host: string; version: string };
  warm: { state: string; scan: string | null };
  ui_built: boolean;
}

/** One ATT&CK technique attached to a row, with where the mapping comes from. */
export interface Technique {
  id: string;
  name: string;
  tactics: string[];
  source: string;
  assumption: boolean;
  reason: string | null;
  basis: string;
}

export interface Counts {
  [key: string]: number;
}

export interface TopPath {
  path_id: string;
  rank: number;
  score: number;
  band: string;
  route: string;
  hops: number;
  conditional: boolean;
  entry: string;
  target: string;
  entry_kind: string;
  target_kind: string;
  techniques: Technique[];
}

export interface TrendPoint {
  scan: string;
  collected_at: string | null;
  findings: number;
  critical_findings: number;
  paths: number;
  top_score: number | null;
}

export interface HygieneResource {
  type: string;
  id: string;
  region: string;
  monthly_cost_usd: number | null;
  note: string;
}

export interface Spend {
  month_to_date_usd: number;
  budget_usd: number;
  percent: number;
  by_service: Record<string, number>;
  over_budget: boolean;
}

export interface Hygiene {
  available: boolean;
  checked_at?: string;
  resources?: HygieneResource[];
  billable_now_usd?: number;
  spend?: Spend | null;
}

export interface RunsSummary {
  available: boolean;
  total?: number;
  by_status?: Counts;
  by_mode?: Counts;
  by_delivery?: Counts;
  awaiting_approval?: number;
}

export interface Overview {
  scan: string;
  collected_at: string | null;
  region: string | null;
  checks_run: number;
  checks_skipped: number;
  checks_total: number;
  findings: number;
  findings_by_severity: Counts;
  findings_by_service: Counts;
  findings_by_cis_area: Counts;
  findings_by_level: Counts;
  paths: number;
  paths_by_severity: Counts;
  paths_by_band_all: Counts;
  conditional_paths: number;
  trend: TrendPoint[];
  warnings: string[];
  spend: { month_to_date_usd: number; budget_usd: number; percent: number } | null;
  top_paths: TopPath[];
  score_histogram: { from: number; to: number; count: number }[];
  top_score: number | null;
  nodes: number;
  edges: number;
  hygiene: Hygiene;
  runs: RunsSummary;
  mitre: {
    version: string;
    techniques: number;
    covered: number;
    not_covered: number;
    percent: number;
    with_detection_rule: number;
  };
  problems: string[];
}

export interface FindingRow {
  id: number;
  check_id: string;
  title: string;
  severity: string;
  service: string;
  cis_area: string;
  cis_ref: string | null;
  level: string;
  note: string | null;
  resource: string;
  fix_hint: string;
  status: string;
  created_at: string | null;
  updated_at: string | null;
  evidence: unknown;
  evidence_bytes: number;
  evidence_truncated: boolean;
  evidence_preview?: string;
  techniques: Technique[];
}

export interface CatalogueRow {
  check_id: string;
  title: string;
  severity: string;
  cis_area: string;
  level: string;
  result: string;
  service: string;
  cis_ref: string | null;
  fix_hint: string;
  note: string | null;
  findings: number;
  state: "pass" | "finding" | "skipped";
  skipped_reason: string | null;
  techniques: Technique[];
}

export interface Findings {
  scan: string;
  rows: FindingRow[];
  catalogue: CatalogueRow[];
  skipped: { check_id: string; reason: string }[];
  checks_run: number;
  checks_total: number;
  by_severity: Counts;
  by_service: Counts;
  by_cis_area: Counts;
  by_level: Counts;
}

export interface AlertRow {
  id: number;
  time: string;
  rule_id: string;
  title: string;
  severity: string;
  was: string;
  technique: string | null;
  techniques: Technique[];
  also: Technique[];
  actor: string;
  relations: string[];
  path_completing: boolean;
  in_progress: boolean;
  otx_ip: string | null;
  otx_pulses: number | null;
  otx_names: string[];
  otx_tags: string[];
  tactic: string | null;
  action: string | null;
  mode: string | null;
  delivery: string | null;
}

export interface SessionStep {
  time: string;
  operation: string;
  tactic: string;
  source_ip: string;
  refused: boolean;
  rules: string[];
  edges: string[];
}

export interface AttackSession {
  id: string;
  principal: string;
  start: string;
  end: string;
  tactics: string[];
  source_ips: string[];
  edges_walked: string[];
  steps: SessionStep[];
}

export interface RescoredPath {
  path_id: string;
  before: number;
  after: number;
  T: number;
  O: number;
}

export interface Alerts {
  scan: string;
  available: boolean;
  reason: string | null;
  tactic_lanes: { shortname: string; name: string }[];
  events: number;
  alerts: AlertRow[];
  paths: RescoredPath[];
  sessions: AttackSession[];
  skipped: { rule_id: string; reason: string }[];
  otx_mode?: string;
}

export interface PathFactors {
  E: number;
  I: number;
  A: number;
  T: number;
  O: number;
}
export interface CutEdge {
  src: string;
  dst: string;
  type: string;
  key: string;
}
/** One row of the ranked path list (/api/scans/{scan}/paths). */
export interface PathRow extends PathFactors {
  path_id: string;
  rank: number;
  score: number;
  band: string;
  route: string;
  hops: number;
  conditional: boolean;
  entry: string;
  target: string;
  cheapest_fix?: string;
  entry_type?: string;
  target_type?: string;
  entry_kind?: string;
  target_kind?: string;
  planted?: string[];
  techniques?: Technique[];
  cheapest_fix_edges?: CutEdge[];
  birth_time?: string | null;
}
export interface PathsAnswer {
  scan: string;
  rows: PathRow[];
  warnings: string[];
  by_band: Counts;
  histogram: { from: number; to: number; count: number }[];
}
export type EdgeStatus = "normal" | "cut" | "conditional" | "removed";
/** A node of any graph answer (merged, account, one path, before and after a fix). */
export interface GraphNodeItem {
  id: string;
  label: string;
  type: string;
  kind: string;
  /** entry, target or empty: the part this node plays in the paths drawn. */
  role?: string;
  arn: string | null;
  sensitivity: string | null;
  attrs: Record<string, unknown>;
  evidence: unknown;
  evidence_bytes: number;
  evidence_truncated: boolean;
  evidence_preview?: string;
  planted: string | null;
  planted_tags: string[];
  path_ids: string[];
  paths?: number;
  level?: number;
  in_degree?: number;
  out_degree?: number;
}
export interface GraphEdgeItem {
  id: number | string;
  src: string;
  dst: string;
  type: string;
  key: string;
  label: string;
  status: EdgeStatus;
  paths?: number;
  fix: string;
  fix_cost: number | null;
  conditional: boolean;
  attrs: Record<string, unknown>;
  evidence: unknown;
  evidence_bytes: number;
  evidence_truncated: boolean;
  evidence_preview?: string;
  planted: string | null;
  planted_tags: string[];
  techniques: Technique[];
  provenance: Record<string, unknown> | null;
  path_ids: string[];
}
export interface PathSummary {
  id: string;
  label: string;
  score: number;
  band: string;
  nodes: string[];
  edges: (number | string)[];
  cut: string[];
}
export interface MergedGraph {
  merged: boolean;
  scan?: string;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  paths: PathSummary[];
  counts?: {
    nodes: number;
    edges: number;
    paths: number;
    cut_edges: number;
    edge_types: Counts;
    node_kinds: Counts;
  };
}
export interface AccountGraph {
  scan: string;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  counts: {
    nodes: number;
    edges: number;
    edges_in_paths: number;
    nodes_in_paths: number;
    edge_types: Counts;
    node_types: Counts;
    node_kinds: Counts;
  };
}
export interface PathEdgeRow {
  index: number;
  src: string;
  dst: string;
  type: string;
  key: string;
  label: string;
  conditional: boolean;
  attrs: Record<string, unknown>;
  fix: string;
  fix_cost: number | null;
  evidence: unknown;
  evidence_bytes: number;
  evidence_truncated: boolean;
  evidence_preview?: string;
  planted: string | null;
  planted_tags: string[];
  techniques: Technique[];
  provenance: Record<string, unknown> | null;
  in_cheapest_cut: boolean;
}
export interface PathDetail {
  scan: string;
  path_id: string;
  score: number;
  band: string;
  route: string;
  entry: string;
  target: string;
  entry_label: string;
  target_label: string;
  entry_type: string;
  target_type: string;
  conditional: boolean;
  hops: number;
  factors: PathFactors;
  breakdown: { factor: string; value: number; meaning: string }[];
  formula: string;
  cheapest_cut: string[];
  nodes: GraphNodeItem[];
  edges: PathEdgeRow[];
  best_cut: { src: string; dst: string; type: string; key: string; label: string }[];
  birth_time: string | null;
  completing_event: Record<string, unknown> | null;
  planted: string[];
  techniques: Technique[];
  score_steps: { label: string; value: number; running: number }[];
  chain: MergedGraph | null;
}
export interface ProvenanceRow {
  index: number;
  edge: string;
  src: string;
  dst: string;
  type: string;
  key: string;
  known: boolean;
  confidence: string;
  evidence_source: string | null;
  validated: boolean;
  event_id: string | null;
  event_name: string | null;
  time: string | null;
  actor: string | null;
  source_ip: string | null;
  user_agent: string | null;
  origin: string | null;
  drift: boolean;
  reason: string;
}
export interface ProvenanceTimelineItem {
  index: number;
  edge: string;
  time: string;
  confidence: string;
  event_name: string | null;
  actor: string | null;
  origin: string | null;
  drift: boolean;
}
export interface Provenance {
  scan: string;
  path_id: string;
  available: boolean;
  reason: string | null;
  rows: ProvenanceRow[];
  timeline: ProvenanceTimelineItem[];
  birth_time: string | null;
  completing_edge: string | null;
  drift: boolean;
  confidence: Counts;
  origins: Counts;
  evidence_sources: Counts;
  validated: number;
  path_birth_time: string | null;
  path_completing_event: Record<string, unknown> | null;
}
export interface VerificationCheck {
  id: string;
  name: string;
  status: string;
  reason: string;
  required: boolean;
}
export interface PatchOp {
  op: string;
  [key: string]: unknown;
}
export interface Patch {
  patch_id: string;
  target_path: string;
  ops: PatchOp[];
  rationale: string;
  generator: string;
}
export interface BundleSummary {
  folder: string;
  manifest: Record<string, unknown> | null;
  patch: Record<string, unknown> | null;
  verdict: Record<string, unknown> | null;
  diff: Record<string, unknown> | null;
  transcript: unknown;
}
export interface Verification {
  scan: string;
  path_id: string;
  route: string;
  path_score: number;
  verified: boolean;
  patch: Patch | null;
  checks: VerificationCheck[];
  warnings: string[];
  replay_size: number;
  replay_applicable: number;
  complete: boolean;
  tried: { patch_id: string; passed: boolean; feedback: string }[];
  diff: {
    paths_removed: string[];
    paths_added: string[];
    paths_changed: string[];
    edges_removed: string[];
    edges_added: string[];
  } | null;
  removed_edges: string[];
  removed: string[][];
  bundles: BundleSummary[];
  summary: {
    checks_passed: number;
    checks_failed: number;
    checks_total: number;
    replay_allowed: string;
    candidates_tried: number;
    complete: boolean;
    verified: boolean;
    edges_removed: number;
  };
  patch_ops: PatchOp[];
  not_run_offline: string[];
  offline_note: string | null;
  before: MergedGraph | null;
  after: MergedGraph | null;
}
