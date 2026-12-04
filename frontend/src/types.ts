export type AppView =
  | "overview"
  | "workbench"
  | "triage"
  | "mitre"
  | "hardening"
  | "cvss-nse"
  | "executive";

export type BrandContext = "portfolio" | "academic";

export interface RiskScores {
  before_score: number;
  before_grade: string;
  after_score: number;
  after_grade: string;
  reduction_points: number;
  reduction_pct: number;
  residual_note: string;
}

export interface FunnelMetrics {
  raw_cve_occurrences: number;
  unique_cves_cvss7: number;
  in_cisa_kev: number;
  high_epss_50plus: number;
  confirmed_active_findings: number;
  top_priority_count: number;
}

export interface KevInfo {
  vendor: string;
  product: string;
  name: string;
  date_added: string;
  ransomware: string;
  action: string;
}

export interface CveRecord {
  cve: string;
  cvss: number;
  port: number;
  service: string;
  version: string;
  service_label: string;
  has_public_exploit_flag: boolean;
  in_kev: boolean;
  kev_info: KevInfo | null;
  epss: number | null;
  epss_percentile: number | null;
}

export interface ConfirmedFinding {
  rank: number;
  port: string;
  service: string;
  title: string;
  id_ref: string;
  cvss: number;
  cvss_vector: string;
  severity: string;
  confirmation: string;
  evidence: string;
  why_top: string;
  epss?: number;
  in_kev?: boolean;
}

export interface HardeningCheck {
  id: string;
  tier: string;
  port: string;
  service: string;
  control: string;
  before_status: string;
  after_status: string;
  mitigated: boolean;
  verification_cmd: string;
}

export interface PortItem {
  port: number;
  service: string;
  product: string;
  version: string;
}

export interface HardeningData {
  has_post_data: boolean;
  open_ports_before: number;
  open_ports_after: number | null;
  ports_closed_delta: number;
  pre_open_list: PortItem[];
  post_open_list: PortItem[];
  checks: HardeningCheck[];
  pam_forensic_note?: {
    title: string;
    summary: string;
  };
}

export interface SuricataAlert {
  id: string;
  timestamp: string;
  sid: string;
  signature: string;
  category: string;
  severity: number;
  src_ip: string;
  src_port: string | number;
  dest_ip: string;
  dest_port: string | number;
  proto: string;
  http_user_agent: string;
  http_url: string;
  http_status: string | number;
  metadata: Record<string, unknown>;
}

export interface AlertsPayload {
  mode: "live" | "offline_snapshot";
  live_docker: boolean;
  alerts: SuricataAlert[];
  total_alerts: number;
  counts_by_sid: Record<string, number>;
  http_events: number;
  file_size: number;
  topology_status: "idle" | "recon_detected" | "evasion_caught" | "critical_backdoor" | "alert";
}

export interface LabActionMeta {
  id: string;
  title: string;
  short_label: string;
  phase: string;
  academic_ref: string;
  description: string;
  expected_sids: string[];
  command_preview: string;
}

export interface MitreTactic {
  id: string;
  name: string;
  label_es: string;
}

export interface MitreTechnique {
  technique_id: string;
  tactic_id: string;
  name: string;
  lab_activity: string;
  host_log_visibility: "none" | "partial" | "full";
  host_log_detail: string;
  suricata_sids: string[];
  hardening_check_ids: string[];
  academic_ref: string;
  alert_hits: number;
  ids_detected: boolean;
  mitigated: boolean;
  mitigated_controls: string;
}

export interface MitreMatrix {
  tactics: MitreTactic[];
  techniques: MitreTechnique[];
  summary: {
    total_techniques: number;
    ids_covered: number;
    ids_triggered: number;
    hardening_mitigated: number;
    host_blindspots: number;
  };
}

export interface CvssPreset {
  id: string;
  label: string;
  description: string;
  vector: string;
}

export interface ClassroomIpRow {
  ip: string;
  requests: number;
  category: string;
  label: string;
}

export interface FullStateResponse {
  version: string;
  containers: { objetivo: boolean; atacante: boolean; suricata: boolean };
  live_docker: boolean;
  suricata_rules: string;
  actions: LabActionMeta[];
  cvss_presets: CvssPreset[];
  mitre: MitreMatrix;
  data: {
    generated_at: string;
    group: {
      name: string;
      members: string[];
      course: string;
      teachers: string;
    };
    enrichment_meta: {
      kev_fetched: boolean;
      epss_fetched: boolean;
      kev_catalog_size: number;
      epss_matched: number;
    };
    funnel: FunnelMetrics;
    risk_scores: RiskScores;
    service_cve_distribution: Record<string, number>;
    cves: CveRecord[];
    confirmed_findings: ConfirmedFinding[];
    phpcgi_check: {
      cve: string;
      script: string;
      categories: string[];
      confirmed: boolean;
      reason: string;
    };
    classroom_apache_logs: {
      target_vm_ip: string;
      own_ip: string;
      total_nmap_hits: number;
      pre_class_hits: number;
      class_estimated_hits: number;
      nse_user_agent: string;
      nse_probed_paths: string[];
      group_size: number;
      ips: ClassroomIpRow[];
    };
    hardening: HardeningData;
    custom_nse: {
      filename: string;
      categories: string[];
      source: string;
      sample_output: string;
    };
    executive_summary: {
      lines: string[];
      risk_level: string;
      risk_after_hardening: string;
    };
  };
}

export type InspectorItem =
  | { kind: "cve"; data: CveRecord }
  | { kind: "finding"; data: ConfirmedFinding }
  | { kind: "alert"; data: SuricataAlert };
