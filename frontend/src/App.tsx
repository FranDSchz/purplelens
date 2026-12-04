import { useCallback, useEffect, useState } from "react";
import { Printer, RefreshCw } from "lucide-react";
import type {
  AlertsPayload,
  AppView,
  BrandContext,
  FullStateResponse,
  InspectorItem,
  SuricataAlert,
} from "./types";
import { loadStaticBundle, type StaticActionReplay } from "./lib/dataClient";
import { Sidebar } from "./components/Sidebar";
import { OverviewView } from "./components/OverviewView";
import { WorkbenchView } from "./components/WorkbenchView";
import { TriageView } from "./components/TriageView";
import { MitreMatrixView } from "./components/MitreMatrixView";
import { HardeningView } from "./components/HardeningView";
import { CvssNseView } from "./components/CvssNseView";
import { ExecutiveView } from "./components/ExecutiveView";
import { InspectorDrawer } from "./components/InspectorDrawer";
import { AuditReportView } from "./components/AuditReportView";

const EMPTY_ALERTS: AlertsPayload = {
  mode: "offline_snapshot",
  live_docker: false,
  alerts: [],
  total_alerts: 0,
  counts_by_sid: {},
  http_events: 0,
  file_size: 0,
  topology_status: "idle",
};

const VIEW_TITLES: Record<AppView, string> = {
  overview: "Overview",
  workbench: "Purple Team Workbench",
  triage: "Risk-Based Triage (KEV / EPSS)",
  mitre: "MITRE ATT&CK Coverage",
  hardening: "Hardening Verification",
  "cvss-nse": "CVSS v3.1 & Custom NSE",
  executive: "Executive Risk Brief",
};

const FORCE_STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === "true";

function summarizeStaticAlerts(list: SuricataAlert[]): AlertsPayload {
  const counts: Record<string, number> = {};
  for (const a of list) {
    counts[a.sid] = (counts[a.sid] || 0) + 1;
  }
  let topo: AlertsPayload["topology_status"] = "idle";
  if ((counts["1000001"] || 0) > 0) topo = "critical_backdoor";
  else if ((counts["1000003"] || 0) > 0) topo = "evasion_caught";
  else if ((counts["1000002"] || 0) > 0 || (counts["1000004"] || 0) > 0) topo = "recon_detected";
  else if (list.length > 0) topo = "alert";

  return {
    mode: "offline_snapshot",
    live_docker: false,
    alerts: list,
    total_alerts: list.length,
    counts_by_sid: counts,
    http_events: 0,
    file_size: 0,
    topology_status: topo,
  };
}

export default function App() {
  const [activeView, setActiveView] = useState<AppView>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [brandContext, setBrandContext] = useState<BrandContext>("portfolio");
  const [alertsMode, setAlertsMode] = useState<"auto" | "live" | "snapshot">("auto");
  const [staticDemoMode, setStaticDemoMode] = useState<boolean>(FORCE_STATIC_DEMO);
  const [staticReplays, setStaticReplays] = useState<Record<string, StaticActionReplay>>({});
  const [staticMasterAlerts, setStaticMasterAlerts] = useState<SuricataAlert[]>([]);
  const [state, setState] = useState<FullStateResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertsPayload>(EMPTY_ALERTS);
  const [inspectorItem, setInspectorItem] = useState<InspectorItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  const hydrateStaticBundle = useCallback(async () => {
    const bundle = await loadStaticBundle();
    setStaticDemoMode(true);
    setState(bundle.state);
    setAlerts(bundle.alerts);
    setStaticMasterAlerts(bundle.alerts.alerts);
    setStaticReplays(bundle.action_replays);
    setError(null);
  }, []);

  const fetchState = useCallback(async () => {
    if (FORCE_STATIC_DEMO) {
      try {
        await hydrateStaticBundle();
      } catch (err) {
        setError(String(err));
      }
      return;
    }

    try {
      const res = await fetch("/api/state");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json: FullStateResponse = await res.json();
      setStaticDemoMode(false);
      setState(json);
      setError(null);
    } catch {
      // Automatic fallback to static demo bundle if backend API isn't running
      try {
        await hydrateStaticBundle();
      } catch (fallbackErr) {
        setError(String(fallbackErr));
      }
    }
  }, [hydrateStaticBundle]);

  const fetchAlerts = useCallback(async () => {
    if (staticDemoMode) return;
    try {
      const res = await fetch(`/api/alerts?mode=${encodeURIComponent(alertsMode)}`);
      if (!res.ok) return;
      const json: AlertsPayload = await res.json();
      setAlerts(json);
    } catch {
      // ignore transient errors
    }
  }, [alertsMode, staticDemoMode]);

  useEffect(() => {
    fetchState();
  }, [fetchState]);

  // Live SSE alerts stream when connected to local FastAPI backend
  useEffect(() => {
    if (staticDemoMode) return;
    fetchAlerts();
    const es = new EventSource(`/api/alerts/stream?mode=${encodeURIComponent(alertsMode)}`);
    es.addEventListener("alerts", (ev) => {
      try {
        const parsed: AlertsPayload = JSON.parse((ev as MessageEvent).data);
        setAlerts(parsed);
      } catch {
        // ignore
      }
    });
    const fallbackInterval = window.setInterval(fetchAlerts, 4500);
    return () => {
      es.close();
      window.clearInterval(fallbackInterval);
    };
  }, [alertsMode, fetchAlerts, staticDemoMode]);

  // Refresh MITRE alert counters in backend mode
  useEffect(() => {
    if (!state || staticDemoMode) return;
    fetch(`/api/mitre?mode=${encodeURIComponent(alertsMode)}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((mitre) => {
        if (mitre) {
          setState((prev) => (prev ? { ...prev, mitre } : prev));
        }
      })
      .catch(() => {});
  }, [alerts.total_alerts, alertsMode, staticDemoMode]);

  const handleStaticClearAlerts = () => {
    setAlerts(summarizeStaticAlerts([]));
  };

  const handleStaticRestoreAlerts = () => {
    setAlerts(summarizeStaticAlerts(staticMasterAlerts));
  };

  const handleStaticInjectActionAlerts = (sids: string[]) => {
    const matched = staticMasterAlerts.filter((a) => sids.includes(a.sid));
    if (!matched.length) return;
    const stamped = matched.map((a, i) => ({
      ...a,
      id: `replay-${Date.now()}-${i}-${a.sid}`,
      timestamp: new Date().toISOString(),
    }));
    setAlerts((prev) => summarizeStaticAlerts([...stamped, ...prev.alerts].slice(0, 120)));
  };

  const handleSelectView = (view: AppView) => {
    setActiveView(view);
    window.scrollTo({ top: 0, behavior: "instant" });
  };

  const handlePrintPdf = () => {
    window.print();
  };

  if (error) {
    return (
      <div className="min-h-screen bg-[#09090b] flex items-center justify-center p-6 text-zinc-200">
        <div className="max-w-md rounded-xl bg-[#111114] border border-red-500/30 p-6 text-center space-y-3">
          <div className="text-sm font-semibold text-red-400">No se pudo cargar PurpleLens</div>
          <p className="text-xs text-zinc-400 font-mono">{error}</p>
          <button
            onClick={fetchState}
            className="px-4 py-2 rounded-lg bg-violet-600 hover:bg-violet-500 text-xs font-medium text-white"
          >
            Reintentar
          </button>
        </div>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="min-h-screen bg-[#09090b] flex items-center justify-center text-zinc-400 text-sm font-mono">
        Inicializando PurpleLens Workbench...
      </div>
    );
  }

  return (
    <>
      <div className="no-print min-h-screen flex bg-[#09090b] text-zinc-100">
        <Sidebar
          activeView={activeView}
          onSelectView={handleSelectView}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
          brandContext={brandContext}
          onToggleBrand={() => setBrandContext((b) => (b === "portfolio" ? "academic" : "portfolio"))}
          alertCount={alerts.total_alerts}
          containers={state.containers}
        />

        <div className="flex-1 flex flex-col min-w-0">
          {/* Top utility bar */}
          <header className="h-14 px-6 border-b border-white/[0.08] bg-[#09090b]/90 backdrop-blur-md sticky top-0 z-20 flex items-center justify-between gap-4">
            <div className="flex items-center gap-2 text-xs min-w-0">
              <span className="text-zinc-500 font-medium">PurpleLens</span>
              <span className="text-zinc-700">/</span>
              <span className="text-zinc-100 font-semibold truncate">{VIEW_TITLES[activeView]}</span>
              {brandContext === "academic" && (
                <span className="hidden md:inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-mono bg-violet-500/15 text-violet-300 border border-violet-500/30">
                  UTN FRRe · TP3 G5
                </span>
              )}
            </div>

            <div className="flex items-center gap-2.5">
              <button
                onClick={() => {
                  if (staticDemoMode) {
                    handleStaticRestoreAlerts();
                  } else {
                    setAlertsMode((m) => (m === "snapshot" ? "auto" : "snapshot"));
                  }
                }}
                className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-[#111114] border border-white/[0.08] hover:border-white/[0.18] text-zinc-300 transition-colors"
                title={
                  staticDemoMode
                    ? "Modo Demo Público (telemetría verificada de laboratorio)"
                    : "Alternar entre Suricata Live y Snapshot Offline"
                }
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    alerts.mode === "live"
                      ? "bg-emerald-400"
                      : staticDemoMode
                        ? "bg-violet-400"
                        : "bg-amber-400"
                  }`}
                />
                <span>
                  {alerts.mode === "live"
                    ? "Suricata Live"
                    : staticDemoMode
                      ? "Live Demo · Verified Lab Data"
                      : "Offline Snapshot"}
                </span>
              </button>

              {!staticDemoMode && (
                <button
                  onClick={() => {
                    fetchState();
                    fetchAlerts();
                  }}
                  className="p-1.5 rounded-lg bg-[#111114] border border-white/[0.08] hover:border-white/[0.18] text-zinc-400 hover:text-zinc-100 transition-colors"
                  title="Refrescar telemetría"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                </button>
              )}

              <button
                onClick={handlePrintPdf}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white/[0.06] hover:bg-white/[0.11] text-zinc-100 border border-white/[0.1] transition-colors"
              >
                <Printer className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Exportar PDF</span>
              </button>
            </div>
          </header>

          {/* Main view container */}
          <main className="flex-1 p-6 max-w-[1460px] w-full mx-auto">
            {activeView === "overview" && (
              <OverviewView
                state={state}
                alerts={alerts}
                brandContext={brandContext}
                onNavigate={handleSelectView}
                onInspect={setInspectorItem}
              />
            )}

            {activeView === "workbench" && (
              <WorkbenchView
                state={state}
                alerts={alerts}
                brandContext={brandContext}
                staticDemoMode={staticDemoMode}
                staticReplays={staticReplays}
                alertsMode={alertsMode}
                onChangeAlertsMode={setAlertsMode}
                onStaticClearAlerts={handleStaticClearAlerts}
                onStaticRestoreAlerts={handleStaticRestoreAlerts}
                onStaticInjectActionAlerts={handleStaticInjectActionAlerts}
                onRefreshState={fetchState}
                onRefreshAlerts={fetchAlerts}
                onInspect={setInspectorItem}
              />
            )}

            {activeView === "triage" && (
              <TriageView
                state={state}
                brandContext={brandContext}
                onInspect={setInspectorItem}
              />
            )}

            {activeView === "mitre" && (
              <MitreMatrixView mitre={state.mitre} brandContext={brandContext} />
            )}

            {activeView === "hardening" && (
              <HardeningView state={state} brandContext={brandContext} />
            )}

            {activeView === "cvss-nse" && (
              <CvssNseView state={state} brandContext={brandContext} />
            )}

            {activeView === "executive" && (
              <ExecutiveView
                state={state}
                brandContext={brandContext}
                onExportPdf={handlePrintPdf}
              />
            )}
          </main>
        </div>

        <InspectorDrawer item={inspectorItem} onClose={() => setInspectorItem(null)} />
      </div>

      {/* Dedicated light-theme PDF print view */}
      <AuditReportView state={state} brandContext={brandContext} />
    </>
  );
}
