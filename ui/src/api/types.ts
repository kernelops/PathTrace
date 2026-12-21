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

// ---------------------------------------------------------------- Response, Auto-response, MITRE ATT&CK
export interface Stats {
  n: number;
  mean?: number;
  median: number;
  p95: number;
  min?: number;
  max: number;
}
export interface DeliveryStats {
  runs: number;
  mttd: Stats | null;
  mttr: Stats | null;
}
export interface UndoStep {
  op?: string;
  action?: string;
  target?: unknown;
  before?: unknown;
  [key: string]: unknown;
}
export interface UndoRecordJson {
  patch_id: string;
  applied_at: string;
  steps: UndoStep[];
}
export interface RunRow {
  run_id: string;
  rule_id: string;
  title: string;
  severity: string;
  resource: string;
  action: string;
  mode: string;
  status: string;
  file_status: string;
  delivery: string;
  t0: string | null;
  t1: string | null;
  t2: string | null;
  t3: string | null;
  t4: string | null;
  time: string | null;
  mttd_s: number | null;
  mttr_s: number | null;
  steps: Record<string, number>;
  detail: string;
  patch: Patch | null;
  patch_id: string;
  patch_ops: PatchOp[];
  has_patch: boolean;
  undo: UndoRecordJson | null;
  undo_patch_id: string;
  has_undo: boolean;
  can_approve: boolean;
  can_deny: boolean;
  undo_available: boolean;
  approve_prompt: string | null;
  undo_prompt: string | null;
  techniques: Technique[];
}
export interface RunInterval {
  name: string;
  from: string;
  to: string;
  text: string;
  start: string | null;
  end: string | null;
  offset_s: number | null;
  seconds: number | null;
}
export interface RunSafeguard {
  id: string;
  name: string;
  configured: string;
  outcome: string;
}
export interface EventPattern {
  "detail-type"?: string[];
  source?: string[];
  detail?: Record<string, unknown>;
  [key: string]: unknown;
}
/** A run with what the Auto-response page derives from it. */
export interface RunFull extends RunRow {
  rule: {
    title: string | null;
    predicate: string | null;
    pattern: EventPattern | null;
    attack: { tactic: string; technique: string; also: string[] } | null;
    delivery: string | null;
  };
  technique: Technique[];
  declared_mode: string;
  effective_route: string;
  route_basis: string;
  why_manual: string | null;
  lambda: string | null;
  operation: string | null;
  state_path: string[];
  state_path_basis: string;
  intervals: RunInterval[];
  safeguards: RunSafeguard[];
  before_state: { op: string | null; target: unknown; before: unknown }[];
  intended_after: string | null;
  verification: { checked: boolean; evidence: string };
}
export interface ResponseAnswer {
  available: boolean;
  reason?: string;
  runs: RunRow[];
  queue: RunRow[];
  undoable: RunRow[];
  counts: Record<string, number>;
  mttd: Stats | null;
  mttr: Stats | null;
  by_delivery: Record<string, DeliveryStats>;
  by_mode: Record<string, DeliveryStats>;
  slowest_step: { step: string; median_s: number } | null;
  executor: ExecutorInfo;
  log: string[];
  statuses: string[];
}
export interface VerifyCheck {
  id: string;
  name: string;
  status: string;
  reason: string;
}
export interface RunVerify {
  run_id: string;
  scan: string;
  status: "pass" | "fail" | "cannot_check";
  passed: boolean;
  patch_id?: string;
  complete?: boolean;
  feedback: string;
  checks?: VerifyCheck[];
  warnings?: string[];
  replay_size?: number;
  replay_applicable?: number;
}
export interface GateAnswer {
  ok: boolean;
  run_id: string;
  status: string;
  run: RunRow;
  log: string[];
  undo_record?: UndoRecordJson;
}
export interface PipelineTiming {
  interval: string;
  delivery: string;
  text: string;
  stats: Stats;
}
export interface PipelineRetry {
  errors: string[];
  interval_s: number | null;
  max_attempts: number | null;
  backoff_rate: number | null;
}
export interface PipelineNode {
  id: string;
  label: string;
  group: "front" | "state";
  type: string;
  comment: string | null;
  function?: string | null;
  handler?: string | null;
  timeout_s?: number | null;
  memory_mb?: number | null;
  wait_timeout_s?: number | null;
  wait_for_callback?: boolean;
  start: boolean;
  end: boolean;
  next: string | null;
  default: string | null;
  choices?: { condition: string; next: string }[];
  retry?: PipelineRetry[];
  catch?: { errors: string[]; next: string; result_path: string | null }[];
  timing: PipelineTiming[];
  within: { interval: string; text: string; stats: Stats } | null;
  runs: number;
  timed: boolean;
}
export interface PipelineEdge {
  id: string;
  src: string;
  dst: string;
  kind: "front" | "next" | "choice" | "default" | "catch";
  label: string;
}
export interface IntervalDef {
  name: string;
  from: string;
  to: string;
  text: string;
}
export interface AutoRule {
  id: string;
  title: string;
  description: string;
  severity: string;
  tactic: string;
  technique: string;
  also: string[];
  techniques: Technique[];
  action: string;
  declared_mode: string;
  effective_mode: string;
  effective_reason: string;
  has_lambda: boolean;
  lambda: string | null;
  delivery: string;
  runs_in: string[];
  predicate: string;
  needs: string[];
  window: unknown;
  state: string;
  pattern: EventPattern | null;
  runs_seen: number;
  file: string;
}
export interface AutoLambda {
  action: string;
  function: string;
  state: string;
  operation: string;
  summary: string;
  handler: string | null;
  timeout_s: number | null;
  memory_mb: number | null;
  rules: string[];
  runs: number;
  runs_done: number;
}
export interface SafeguardItem {
  id: string;
  name: string;
  value: string;
  text: string;
}
export interface TimingGroup {
  runs: number;
  mttd: Stats | null;
  mttr: Stats | null;
}
export interface AutoResponse {
  available: boolean;
  reason: string | null;
  pipeline: {
    start_at: string;
    comment: string | null;
    nodes: PipelineNode[];
    edges: PipelineEdge[];
    state_count: number;
    front_count: number;
    intervals: IntervalDef[];
    untimed_note: string;
  };
  runs: RunFull[];
  rules: AutoRule[];
  lambdas: AutoLambda[];
  safeguards: { items: SafeguardItem[]; settings: Record<string, unknown>; source: string };
  timing: {
    intervals: Record<string, Stats | null>;
    intervals_by_delivery: Record<string, Record<string, Stats>>;
    waterfall_median: { name: string; text: string; offset_s: number; seconds: number }[];
    slowest_interval: { name: string; median_s: number } | null;
    mttd: Stats | null;
    mttr: Stats | null;
    by_delivery: Record<string, TimingGroup>;
    by_mode: Record<string, TimingGroup>;
    over_time: {
      run_id: string;
      time: string | null;
      mttd_s: number | null;
      mttr_s: number | null;
      status: string;
      delivery: string;
      mode: string;
    }[];
    aim_s: number;
  };
  queue: RunFull[];
  undoable: RunFull[];
  counts: { runs: number; rules: number; lambdas: number; manual_actions: number; rules_record_only: number };
  executor_note: string;
}
export interface AttackSource {
  name: string;
  version: string;
  spec_version: string;
  modified: string;
  url: string;
  sha256: string;
  generated_at: string;
  copyright: string;
}
export interface MitreTactic {
  id: string;
  name: string;
  shortname: string;
  url: string;
  techniques: number;
  sub_techniques: number;
  total: number;
  iaas: number;
  covered: number;
  percent: number;
  empty: boolean;
}
export type MitreSource = "rules" | "response" | "planted" | "checks" | "graph" | "runs" | "alerts";
export interface MitreTechniqueRow {
  id: string;
  name: string;
  tactics: string[];
  parent: string | null;
  platforms: string[];
  in_iaas: boolean;
  url: string;
  description: string;
  sources: MitreSource[];
  covered: boolean;
  assumption_only: boolean;
  counts: Record<string, number>;
  coverage: {
    rules: string[];
    response: string[];
    planted: string[];
    checks: string[];
    graph: string[];
    runs: string[];
    alerts: { rule_id: string; time: string | null }[];
    scan_paths: { scan: string; path_id: string }[];
  };
}
export interface MitreAnswer {
  scan: string | null;
  source: AttackSource;
  tactics: MitreTactic[];
  empty_tactics: MitreTactic[];
  matrix: { tactic: string; techniques: { id: string; children: string[] }[] }[];
  techniques: MitreTechniqueRow[];
  gaps: {
    no_detection_rule: string[];
    no_posture_check: string[];
    not_referenced: string[];
    checks_without_technique: string[];
    planted_without_technique: string[];
    no_source: string[];
  };
  totals: {
    techniques: number;
    iaas: number;
    top_level: number;
    sub_techniques: number;
    covered: number;
    assumption_only: number;
    by_source: Record<string, number>;
    detection_rules: number;
    mapping_rows: number;
    mapping_entries: number;
    assumption_entries: number;
  };
  sources: MitreSource[];
}
export interface MitreEvidence {
  source: string;
  table: string;
  id: string;
  title: string;
  technique: string;
  evidence_kind: string;
  basis: string;
  assumption: boolean;
  reason: string | null;
  file: string;
  script?: string | null;
  severity?: string | null;
  service?: string | null;
  check_title?: string | null;
}
export interface MitreRuleItem {
  id: string;
  title: string;
  severity: string;
  tactic: string;
  role: string;
  action: string;
  mode: string;
  effective_mode: string;
  delivery: string;
  basis: string;
  file: string;
}
export interface MitreDetail {
  scan: string | null;
  id: string;
  name: string;
  tactics: { shortname: string; name: string }[];
  parent: string | null;
  children: string[];
  platforms: string[];
  in_iaas: boolean;
  url: string;
  description: string;
  sources: MitreSource[];
  rules: MitreRuleItem[];
  response_rules: string[];
  planted: MitreEvidence[];
  checks: MitreEvidence[];
  graph: MitreEvidence[];
  runs: { run_id: string; rule_id: string; status: string | null; action: string | null; time: string | null }[];
  alerts: { rule_id: string; time: string | null }[];
  scan_paths: {
    scan: string;
    path_id: string;
    score: number | null;
    band: string | null;
    route: string | null;
  }[];
}
export interface MitreMappingRow extends MitreEvidence {
  technique_name: string;
}
export interface MitreSources {
  source: AttackSource;
  files: { dataset: string; tables: string[]; detections: string };
  rows: MitreMappingRow[];
  no_technique: { table: string; id: string; title: string; reason: string }[];
  counts: { rows: number; assumptions: number; sourced: number };
}
