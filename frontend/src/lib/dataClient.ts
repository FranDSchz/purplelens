import type { AlertsPayload, CveRecord, FullStateResponse } from "../types";

export interface StaticActionReplay {
  id: string;
  title: string;
  command: string;
  expected_sids: string[];
  lines: string[];
}

export interface StaticDemoBundle {
  static_demo: true;
  state: FullStateResponse;
  alerts: AlertsPayload;
  action_replays: Record<string, StaticActionReplay>;
}

let cachedBundle: StaticDemoBundle | null = null;

export async function loadStaticBundle(): Promise<StaticDemoBundle> {
  if (cachedBundle) return cachedBundle;
  const base = import.meta.env.BASE_URL || "/";
  const url = `${base.endsWith("/") ? base : `${base}/`}static-demo/bundle.json`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Static demo bundle unavailable (${res.status})`);
  }
  cachedBundle = (await res.json()) as StaticDemoBundle;
  return cachedBundle;
}

export function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function downloadCvesCsv(cves: CveRecord[]) {
  const header = "CVE,Service,Port,CVSS,In_CISA_KEV,EPSS_Pct,EPSS_Percentile";
  const rows = cves.map((c) =>
    [
      c.cve,
      `"${(c.service || "").replaceAll('"', '""')}"`,
      c.port,
      c.cvss,
      c.in_kev ? "YES" : "NO",
      c.epss ?? "",
      c.epss_percentile ?? "",
    ].join(",")
  );
  triggerDownload("purplelens-triage-cves.csv", [header, ...rows].join("\n"), "text/csv;charset=utf-8");
}

export function downloadAuditJson(data: unknown) {
  triggerDownload(
    "purplelens-audit-export.json",
    JSON.stringify(data, null, 2),
    "application/json;charset=utf-8"
  );
}
