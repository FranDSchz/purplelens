import { useEffect, useRef, useState } from "react";
import {
  Play,
  RotateCcw,
  ShieldAlert,
  SquareTerminal,
  Trash2,
  EyeOff,
  CheckCircle2,
  Radio,
} from "lucide-react";
import type {
  AlertsPayload,
  BrandContext,
  FullStateResponse,
  InspectorItem,
} from "../types";
import type { StaticActionReplay } from "../lib/dataClient";
import { TopologyCanvas } from "./TopologyCanvas";

interface WorkbenchViewProps {
  state: FullStateResponse;
  alerts: AlertsPayload;
  brandContext: BrandContext;
  staticDemoMode: boolean;
  staticReplays: Record<string, StaticActionReplay>;
  alertsMode: "auto" | "live" | "snapshot";
  onChangeAlertsMode: (m: "auto" | "live" | "snapshot") => void;
  onStaticClearAlerts: () => void;
  onStaticRestoreAlerts: () => void;
  onStaticInjectActionAlerts: (sids: string[]) => void;
  onRefreshState: () => void;
  onRefreshAlerts: () => void;
  onInspect: (item: InspectorItem) => void;
}

export function WorkbenchView({
  state,
  alerts,
  brandContext,
  staticDemoMode,
  staticReplays,
  alertsMode,
  onChangeAlertsMode,
  onStaticClearAlerts,
  onStaticRestoreAlerts,
  onStaticInjectActionAlerts,
  onRefreshState,
  onRefreshAlerts,
  onInspect,
}: WorkbenchViewProps) {
  const [runningActionId, setRunningActionId] = useState<string | null>(null);
  const [terminalLines, setTerminalLines] = useState<string[]>([
    "# PurpleLens Allowlisted Action Runner listo.",
    "# Seleccioná un escenario arriba para ejecutar en vivo vía SSE (o en modo Replay si Docker está detenido).",
  ]);
  const [lastCommand, setLastCommand] = useState<string>("");
  const [showRules, setShowRules] = useState(false);
  const termRef = useRef<HTMLDivElement>(null);
  const esRef = useRef<EventSource | null>(null);

  useEffect(() => {
    if (termRef.current) {
      termRef.current.scrollTop = termRef.current.scrollHeight;
    }
  }, [terminalLines]);

  useEffect(() => {
    return () => {
      esRef.current?.close();
    };
  }, []);

  const runAction = (actionId: string) => {
    if (runningActionId) return;
    esRef.current?.close();

    setRunningActionId(actionId);
    setTerminalLines((prev) => [...prev, "", `>>> Iniciando escenario [${actionId}]...`]);

    // Interactive client-side replay when hosted statically (GitHub Pages)
    if (staticDemoMode) {
      const replay = staticReplays[actionId];
      if (!replay) {
        setRunningActionId(null);
        return;
      }
      setLastCommand(replay.command);
      setTerminalLines((prev) => [...prev, `$ ${replay.command}   [DEMO REPLAY · TELEMETRÍA VERIFICADA]`]);

      let idx = 0;
      const timer = window.setInterval(() => {
        if (idx >= replay.lines.length) {
          window.clearInterval(timer);
          setTerminalLines((prev) => [
            ...prev,
            `[FIN] ${actionId} completado con exit_code=0 (demo replay)`,
          ]);
          if (replay.expected_sids.length > 0) {
            onStaticInjectActionAlerts(replay.expected_sids);
          }
          setRunningActionId(null);
          return;
        }
        const lineText = replay.lines[idx];
        idx += 1;
        setTerminalLines((prev) => [...prev.slice(-260), lineText]);
      }, 220);
      return;
    }

    const es = new EventSource(`/api/actions/${encodeURIComponent(actionId)}/stream`);
    esRef.current = es;

    es.addEventListener("start", (ev) => {
      try {
        const d = JSON.parse((ev as MessageEvent).data);
        setLastCommand(d.command || "");
        setTerminalLines((prev) => [
          ...prev,
          `$ ${d.command}   [${d.mode === "live" ? "DOCKER LIVE" : "OFFLINE REPLAY"}]`,
        ]);
      } catch {
        // ignore
      }
    });

    es.addEventListener("line", (ev) => {
      try {
        const d = JSON.parse((ev as MessageEvent).data);
        setTerminalLines((prev) => [...prev.slice(-260), d.text]);
      } catch {
        // ignore
      }
    });

    es.addEventListener("done", (ev) => {
      try {
        const d = JSON.parse((ev as MessageEvent).data);
        setTerminalLines((prev) => [
          ...prev,
          `[FIN] ${d.action_id} finalizó con exit_code=${d.exit_code} (${d.mode})`,
        ]);
      } catch {
        // ignore
      }
      es.close();
      setRunningActionId(null);
      onRefreshAlerts();
      if (actionId === "act5_verify_post" || actionId === "act4_harden") {
        onRefreshState();
      }
    });

    es.onerror = () => {
      es.close();
      setRunningActionId(null);
      setTerminalLines((prev) => [...prev, "[INFO] Conexión SSE cerrada."]);
      onRefreshAlerts();
    };
  };

  const handleClearAlerts = async () => {
    if (staticDemoMode) {
      onStaticClearAlerts();
      return;
    }
    await fetch("/api/alerts/clear", { method: "POST" });
    onChangeAlertsMode("live");
    onRefreshAlerts();
  };

  const handleRestoreAlerts = async () => {
    if (staticDemoMode) {
      onStaticRestoreAlerts();
      return;
    }
    await fetch("/api/alerts/restore", { method: "POST" });
    onChangeAlertsMode("auto");
    onRefreshAlerts();
  };

  const counts = alerts.counts_by_sid || {};
  const classroom = state.data.classroom_apache_logs;
  const classIps = classroom.ips.filter((r) => r.category !== "pre_build");
  const maxClassReq = Math.max(1, ...classIps.map((r) => r.requests));

  return (
    <div className="space-y-5">
      {/* Topology */}
      <TopologyCanvas
        alerts={alerts}
        runningActionId={runningActionId}
        containers={state.containers}
        openPortsCount={state.data.hardening.open_ports_before}
      />

      {/* 4 SID Telemetry Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          {
            sid: "1000001",
            title: "Backdoor 1524 (Zero Trust)",
            sub: "Origen any → 1524 SYN",
            count: counts["1000001"] || 0,
            color: "text-red-400 border-red-500/30 bg-red-500/[0.06]",
          },
          {
            sid: "1000002",
            title: "Firma User-Agent NSE",
            sub: "Se evade cambiando UA",
            count: counts["1000002"] || 0,
            color: "text-amber-300 border-amber-500/30 bg-amber-500/[0.06]",
          },
          {
            sid: "1000003",
            title: "Comportamental 404",
            sub: "Sobrevive al bypass de UA",
            count: counts["1000003"] || 0,
            color: "text-cyan-300 border-cyan-500/30 bg-cyan-500/[0.06]",
          },
          {
            sid: "1000004/5",
            title: "Barrido SYN + FTP Anón.",
            sub: "Port scan & control P15",
            count: (counts["1000004"] || 0) + (counts["1000005"] || 0),
            color: "text-violet-300 border-violet-500/30 bg-violet-500/[0.06]",
          },
        ].map((card) => (
          <div
            key={card.sid}
            className={`rounded-xl border p-3.5 transition-all ${
              card.count > 0 ? card.color : "bg-[#111114] border-white/[0.08] text-zinc-400"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] opacity-80">SID:{card.sid}</span>
              <span className="text-xl font-bold tabular-nums text-zinc-50">{card.count}</span>
            </div>
            <div className="text-xs font-semibold text-zinc-100 mt-1">{card.title}</div>
            <div className="text-[11px] text-zinc-400">{card.sub}</div>
          </div>
        ))}
      </div>

      {/* Main split workbench: Left Action Runner + Terminal | Right Live Suricata Feed */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Allowlisted Action Runner + Streaming Console */}
        <div className="xl:col-span-7 flex flex-col gap-4">
          <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
            <div className="flex items-center justify-between gap-2 mb-3">
              <div>
                <h3 className="text-sm font-semibold text-zinc-100">Escenarios Purple Team (Ejecución Controlada)</h3>
                <p className="text-xs text-zinc-500">
                  Allowlist cerrada en backend (<code>shell=False</code>) · Streaming SSE directo al navegador
                </p>
              </div>
              <span className="text-[11px] font-mono text-zinc-500">
                {runningActionId ? `Corriendo: ${runningActionId}` : "Listo"}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
              {state.actions.map((act) => {
                const isThisRunning = runningActionId === act.id;
                return (
                  <button
                    key={act.id}
                    disabled={Boolean(runningActionId)}
                    onClick={() => runAction(act.id)}
                    className={`text-left p-2.5 rounded-lg border transition-all disabled:opacity-50 ${
                      isThisRunning
                        ? "bg-violet-500/15 border-violet-500/50 text-zinc-50"
                        : "bg-[#16161a] hover:bg-[#1c1c22] border-white/[0.08] hover:border-white/[0.18]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1 mb-1">
                      <span className="text-[10px] font-mono uppercase text-violet-400">
                        {brandContext === "academic" ? act.academic_ref : act.phase}
                      </span>
                      <Play className={`w-3 h-3 ${isThisRunning ? "text-violet-300 animate-pulse" : "text-zinc-500"}`} />
                    </div>
                    <div className="text-xs font-semibold text-zinc-100 leading-snug">{act.short_label}</div>
                    <div className="text-[11px] text-zinc-500 mt-0.5 line-clamp-2">{act.description}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Streaming Terminal */}
          <div className="rounded-xl bg-[#0a0a0d] border border-white/[0.08] overflow-hidden flex flex-col flex-1 min-h-[290px]">
            <div className="px-3.5 py-2 bg-[#111114] border-b border-white/[0.08] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-zinc-300 min-w-0">
                <SquareTerminal className="w-3.5 h-3.5 text-violet-400 shrink-0" />
                <span className="font-mono truncate">{lastCommand || "console://purplelens-runner"}</span>
              </div>
              <button
                onClick={() => setTerminalLines(["# Consola limpiada."])}
                className="text-[11px] text-zinc-500 hover:text-zinc-200 inline-flex items-center gap-1"
              >
                <Trash2 className="w-3 h-3" />
                Limpiar
              </button>
            </div>
            <div
              ref={termRef}
              className="p-3.5 font-mono text-[11.5px] leading-relaxed text-zinc-300 overflow-y-auto max-h-[310px] space-y-0.5"
            >
              {terminalLines.map((line, i) => {
                let cls = "text-zinc-300";
                if (line.startsWith("$ ") || line.startsWith(">>>")) cls = "text-violet-300 font-semibold";
                else if (line.includes("[SURICATA") || line.includes("VULNERABLE")) cls = "text-red-400";
                else if (line.includes("[OK]") || line.includes("closed")) cls = "text-emerald-400";
                else if (line.startsWith("#") || line.startsWith("[SIMULATED")) cls = "text-zinc-500";
                return (
                  <div key={i} className={`whitespace-pre-wrap break-words ${cls}`}>
                    {line || "\u00A0"}
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right: Live Suricata Alert Stream */}
        <div className="xl:col-span-5 rounded-xl bg-[#111114] border border-white/[0.08] flex flex-col min-h-[460px]">
          <div className="p-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                <Radio className={`w-3.5 h-3.5 ${alerts.mode === "live" ? "text-emerald-400" : "text-amber-400"}`} />
                Alertas Suricata ({alerts.total_alerts})
              </h3>
              <p className="text-[11px] text-zinc-500">
                {alerts.mode === "live" ? "Stream vivo desde eve.json" : "Snapshot curado offline (eve_snapshot.json)"}
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                onClick={handleClearAlerts}
                className="px-2 py-1 rounded-md text-[11px] bg-white/[0.04] hover:bg-white/[0.08] text-zinc-300 border border-white/[0.08]"
              >
                Limpiar
              </button>
              <button
                onClick={handleRestoreAlerts}
                className="px-2 py-1 rounded-md text-[11px] bg-white/[0.04] hover:bg-white/[0.08] text-zinc-300 border border-white/[0.08]"
                title="Restaurar todas las alertas"
              >
                <RotateCcw className="w-3 h-3" />
              </button>
              <button
                onClick={() => onChangeAlertsMode(alertsMode === "snapshot" ? "auto" : "snapshot")}
                className="px-2 py-1 rounded-md text-[11px] bg-violet-500/15 hover:bg-violet-500/25 text-violet-300 border border-violet-500/30"
              >
                {alerts.mode === "offline_snapshot" ? "Ir a Live" : "Snapshot"}
              </button>
            </div>
          </div>

          <div className="p-3 overflow-y-auto max-h-[460px] space-y-2 flex-1">
            {alerts.alerts.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center py-12 px-4 text-zinc-500 text-xs">
                <ShieldAlert className="w-6 h-6 mb-2 text-zinc-600" />
                Sin alertas en la ventana actual. Ejecutá <strong>Acto 1</strong> o <strong>Acto 3</strong> a la izquierda, o cargá el Snapshot Offline.
              </div>
            ) : (
              alerts.alerts.slice(0, 60).map((al) => {
                const isCrit = al.sid === "1000001" || al.severity === 1;
                const isBeh = al.sid === "1000003" || al.sid === "1000004";
                return (
                  <button
                    key={al.id}
                    onClick={() => onInspect({ kind: "alert", data: al })}
                    className="w-full text-left rounded-lg bg-[#16161a] hover:bg-[#1c1c22] border border-white/[0.07] hover:border-violet-500/40 p-3 transition-all"
                  >
                    <div className="flex items-center justify-between gap-2 text-[10px] font-mono mb-1">
                      <span
                        className={`px-1.5 py-0.5 rounded font-semibold ${
                          isBeh
                            ? "bg-cyan-500/15 text-cyan-300"
                            : isCrit
                              ? "bg-red-500/15 text-red-400"
                              : "bg-amber-500/15 text-amber-300"
                        }`}
                      >
                        SID:{al.sid}
                      </span>
                      <span className="text-zinc-500 tabular-nums">
                        {(al.timestamp || "").replace("T", " ").slice(11, 19)}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-zinc-100 leading-snug">{al.signature}</div>
                    <div className="mt-1 font-mono text-[11px] text-zinc-400">
                      {al.src_ip}:{al.src_port} → {al.dest_ip}:{al.dest_port}
                    </div>
                    {al.http_user_agent && (
                      <div className="mt-1 text-[10px] font-mono text-zinc-500 truncate">
                        UA: {al.http_user_agent}
                      </div>
                    )}
                  </button>
                );
              })
            )}
          </div>
        </div>
      </div>

      {/* Bottom: Host Log Blindspot + Multi-Origin Apache Log Analysis + Rules Toggle */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 rounded-xl bg-[#111114] border border-white/[0.08] p-4 space-y-3">
          <h3 className="text-sm font-semibold text-zinc-100">
            Contraste de Visibilidad: Host vs. Red {brandContext === "academic" ? "(Punto 11)" : ""}
          </h3>
          <div className="rounded-lg bg-red-500/[0.06] border border-red-500/20 p-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-red-300">
              <EyeOff className="w-3.5 h-3.5" />
              Punto ciego en logs locales · Puerto 1524 (0 entradas)
            </div>
            <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
              <code>inetd</code> lanza <code>/bin/bash</code> directo sin pasar por PAM: <code>last</code>, <code>wtmp</code> y <code>auth.log</code> no registran la sesión. Además, un actor con privilegios <code>root</code> puede alterar logs locales.
            </p>
          </div>
          <div className="rounded-lg bg-emerald-500/[0.06] border border-emerald-500/20 p-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
              <CheckCircle2 className="w-3.5 h-3.5" />
              Servicio con PAM (vsftpd) + Sensor Suricata Out-of-Band
            </div>
            <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
              <code>vsftpd.log</code> sí deja traza (<code>OK LOGIN</code>). El monitoreo pasivo fuera del servidor garantiza alertas inmutables aun ante compromiso total del host.
            </p>
          </div>
          <button
            onClick={() => setShowRules((v) => !v)}
            className="text-xs text-violet-400 hover:text-violet-300 font-medium"
          >
            {showRules ? "Ocultar reglas tp3.rules ▲" : "Inspeccionar reglas cargadas (tp3.rules) ▼"}
          </button>
        </div>

        <div className="lg:col-span-7 rounded-xl bg-[#111114] border border-white/[0.08] p-4">
          <div className="flex items-center justify-between gap-2 mb-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-100">
                {brandContext === "academic"
                  ? `Análisis Forense Apache access.log · Aula (Punto 10 · ${classroom.target_vm_ip})`
                  : "Anomalía de Escaneo Multi-Origen (Apache access.log)"}
              </h3>
              <p className="text-xs text-zinc-500">
                5.345 hits con firma Nmap (5.021 de armado previo <code>192.168.1.6</code> + ~324 en ventana de auditoría · 9 IPs de origen para 4 analistas autorizados → escaneo fuera de alcance).
              </p>
            </div>
          </div>
          <div className="mt-3 space-y-2">
            {classIps.map((row) => {
              const pct = Math.max(3, Math.round((row.requests / maxClassReq) * 100));
              const barColor =
                row.category === "own"
                  ? "bg-emerald-500"
                  : row.category === "out_of_scope"
                    ? "bg-red-500"
                    : row.category === "localhost"
                      ? "bg-zinc-600"
                      : "bg-amber-500/80";
              return (
                <div key={row.ip} className="grid grid-cols-[150px_1fr_44px] items-center gap-3 text-xs">
                  <div className="font-mono text-zinc-300 truncate" title={row.label}>
                    {row.ip}
                    {row.category === "own" && <span className="ml-1 text-[10px] text-emerald-400">★</span>}
                  </div>
                  <div className="h-2 rounded-full bg-white/[0.05] overflow-hidden">
                    <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
                  </div>
                  <div className="font-mono text-right tabular-nums text-zinc-400">{row.requests}</div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {showRules && (
        <div className="rounded-xl bg-[#0a0a0d] border border-white/[0.08] p-4">
          <div className="text-xs font-mono text-zinc-400 mb-2">lab/suricata/tp3.rules</div>
          <pre className="font-mono text-[11.5px] text-zinc-300 overflow-x-auto leading-relaxed">
            {state.suricata_rules}
          </pre>
        </div>
      )}
    </div>
  );
}
