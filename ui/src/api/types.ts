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

export interface PathRow {
  path_id: string;
  rank: number;
  score: number;
  band: string;
  route: string;
  hops: number;
  conditional: boolean;
  entry: string;
  target: string;
}
