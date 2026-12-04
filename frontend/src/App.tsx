import { useCallback, useEffect, useState } from "react";
import { Printer, RefreshCw } from "lucide-react";
import type {
  AlertsPayload,
  AppView,
  BrandContext,
  FullStateResponse,
  InspectorItem,
} from "./types";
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

export default function App() {
  const [activeView, setActiveView] = useState<AppView>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [brandContext, setBrandContext] = useState<BrandContext>("portfolio");
  const [alertsMode, setAlertsMode] = useState<"auto" | "live" | "snapshot">("auto");
  const [state, setState] = useState<FullStateResponse | null>(null);
  const [alerts, setAlerts] = useState<AlertsPayload>(EMPTY_ALERTS);
  const [inspectorItem, setInspectorItem] = useState<InspectorItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchState = useCallback(async () => {
    try {
      const res = await fetch("/api/state");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json: FullStateResponse = await res.json();
      setState(json);
      setError(null);
    } catch (err) {
      setError(String(err));
    }
  }, []);

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await fetch(`/api/alerts?mode=${encodeURIComponent(alertsMode)}`);
      if (!res.ok) return;
      const json: AlertsPayload = await res.json();
      setAlerts(json);
    } catch {
      // ignore transient network errors
    }
  }, [alertsMode]);

  useEffect(() => {
    fetchState();
  }, [fetchState]);

  // Live SSE alerts stream with immediate initial fetch
  useEffect(() => {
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
  }, [alertsMode, fetchAlerts]);

  // Refresh MITRE alert counters cleanly whenever total_alerts changes
  useEffect(() => {
    if (!state) return;
    fetch(`/api/mitre?mode=${encodeURIComponent(alertsMode)}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((mitre) => {
        if (mitre) {
          setState((prev) => (prev ? { ...prev, mitre } : prev));
        }
      })
      .catch(() => {});
  }, [alerts.total_alerts, alertsMode]);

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
          <div className="text-sm font-semibold text-red-400">No se pudo conectar con PurpleLens API</div>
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
                onClick={() => setAlertsMode((m) => (m === "snapshot" ? "auto" : "snapshot"))}
                className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-[#111114] border border-white/[0.08] hover:border-white/[0.18] text-zinc-300 transition-colors"
                title="Alternar entre Suricata Live y Snapshot Offline"
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    alerts.mode === "live" ? "bg-emerald-400" : "bg-amber-400"
                  }`}
                />
                <span>{alerts.mode === "live" ? "Suricata Live" : "Offline Snapshot"}</span>
              </button>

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
                alertsMode={alertsMode}
                onChangeAlertsMode={setAlertsMode}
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
