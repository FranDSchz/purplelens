import type { AlertsPayload } from "../types";

interface TopologyCanvasProps {
  alerts: AlertsPayload;
  runningActionId: string | null;
  containers: { objetivo: boolean; atacante: boolean; suricata: boolean };
  openPortsCount: number;
}

export function TopologyCanvas({
  alerts,
  runningActionId,
  containers,
  openPortsCount,
}: TopologyCanvasProps) {
  const c = alerts.counts_by_sid || {};
  const backdoorHits = c["1000001"] || 0;
  const uaHits = c["1000002"] || 0;
  const behHits = (c["1000003"] || 0) + (c["1000004"] || 0);

  const isRunning = Boolean(runningActionId);
  const status = alerts.topology_status;

  let linkColor = "#3f3f46";
  let statusBadge = "Red aislada en espera";
  let statusTone = "text-zinc-400 bg-zinc-800/80 border-zinc-700";

  if (runningActionId === "act4_harden" || runningActionId === "act5_verify_post") {
    linkColor = "#10b981";
    statusBadge = "Ejecutando remediación / verificación";
    statusTone = "text-emerald-300 bg-emerald-500/15 border-emerald-500/30";
  } else if (runningActionId === "act3_evasion" || status === "evasion_caught") {
    linkColor = "#06b6d4";
    statusBadge = "Evasión UA detectada por regla comportamental";
    statusTone = "text-cyan-300 bg-cyan-500/15 border-cyan-500/30";
  } else if (runningActionId === "act1_blindspot" || runningActionId === "act2_nse" || status === "critical_backdoor") {
    linkColor = "#ef4444";
    statusBadge = "Alerta crítica: acceso puerto 1524 detectado por Suricata";
    statusTone = "text-red-300 bg-red-500/15 border-red-500/30";
  } else if (status === "recon_detected") {
    linkColor = "#f59e0b";
    statusBadge = "Reconocimiento / Escaneo NSE detectado";
    statusTone = "text-amber-300 bg-amber-500/15 border-amber-500/30";
  }

  return (
    <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">
            Topología de Laboratorio Aislado · <span className="font-mono text-zinc-400">10.10.10.0/24</span>
          </h2>
          <p className="text-xs text-zinc-500">
            Monitoreo pasivo out-of-band compartido sobre la interfaz <code className="text-zinc-300">eth0</code> del objetivo
          </p>
        </div>
        <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-1 rounded-full border ${statusTone}`}>
          <span className={`w-1.5 h-1.5 rounded-full ${isRunning ? "animate-ping" : ""}`} style={{ backgroundColor: linkColor }} />
          {statusBadge}
        </span>
      </div>

      <div className="w-full overflow-x-auto">
        <svg viewBox="0 0 960 185" className="w-full min-w-[680px] h-[185px] select-none">
          <defs>
            <marker id="arrowHead" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill={linkColor} />
            </marker>
          </defs>

          {/* Subtle subnet frame */}
          <rect x="12" y="10" width="936" height="165" rx="12" fill="#0c0c0f" stroke="rgba(255,255,255,0.06)" />
          <text x="28" y="29" fill="#52525b" fontSize="10" fontFamily="monospace">
            DOCKER INTERNAL BRIDGE · NO INTERNET EGRESS ON TARGET
          </text>

          {/* Animated Link: Attacker -> Target */}
          <line
            x1="254"
            y1="96"
            x2="378"
            y2="96"
            stroke={linkColor}
            strokeWidth={isRunning || alerts.total_alerts > 0 ? "2.5" : "1.5"}
            className={isRunning ? "animate-flow-fast" : alerts.total_alerts > 0 ? "animate-flow" : ""}
            markerEnd="url(#arrowHead)"
          />
          <text x="316" y="83" textAnchor="middle" fill="#a1a1aa" fontSize="10" fontFamily="monospace">
            Nmap / NSE
          </text>
          <text x="316" y="114" textAnchor="middle" fill="#71717a" fontSize="9.5" fontFamily="monospace">
            TCP / HTTP
          </text>

          {/* Animated TAP Link: Target <-> Suricata */}
          <line
            x1="582"
            y1="96"
            x2="706"
            y2="96"
            stroke={alerts.total_alerts > 0 ? "#8b5cf6" : "#3f3f46"}
            strokeWidth={alerts.total_alerts > 0 ? "2.5" : "1.5"}
            className={alerts.total_alerts > 0 || isRunning ? "animate-flow" : ""}
          />
          <text x="644" y="83" textAnchor="middle" fill="#a78bfa" fontSize="10" fontFamily="monospace">
            eth0 TAP
          </text>
          <text x="644" y="114" textAnchor="middle" fill="#71717a" fontSize="9.5" fontFamily="monospace">
            out-of-band
          </text>

          {/* NODE 1: Attacker */}
          <g transform="translate(34, 46)">
            <rect
              width="218"
              height="102"
              rx="10"
              fill="#141418"
              stroke={isRunning ? "#a855f7" : "rgba(255,255,255,0.12)"}
              strokeWidth="1.2"
            />
            <circle cx="18" cy="22" r="4" fill={containers.atacante ? "#10b981" : "#71717a"} />
            <text x="30" y="26" fill="#fafafa" fontSize="12" fontWeight="600">fc-atacante</text>
            <text x="150" y="26" fill="#a78bfa" fontSize="10" fontFamily="monospace">RED TEAM</text>
            <text x="16" y="48" fill="#a1a1aa" fontSize="11" fontFamily="monospace">10.10.10.10</text>
            <text x="16" y="68" fill="#71717a" fontSize="10">Alpine 3.20 · Nmap 7.95 + NSE</text>
            <text x="16" y="85" fill="#71717a" fontSize="10">Custom Lua: ingreslock-root-check</text>
          </g>

          {/* NODE 2: Target */}
          <g transform="translate(382, 46)">
            <rect
              width="198"
              height="102"
              rx="10"
              fill="#141418"
              stroke={backdoorHits > 0 ? "#ef4444" : "rgba(255,255,255,0.12)"}
              strokeWidth="1.4"
            />
            <circle cx="18" cy="22" r="4" fill={containers.objetivo ? "#10b981" : "#71717a"} />
            <text x="30" y="26" fill="#fafafa" fontSize="12" fontWeight="600">fc-objetivo</text>
            <text x="136" y="26" fill="#f87171" fontSize="10" fontFamily="monospace">TARGET</text>
            <text x="16" y="48" fill="#a1a1aa" fontSize="11" fontFamily="monospace">10.10.10.20</text>
            <text x="16" y="68" fill="#71717a" fontSize="10">Metasploitable 2 (Linux 2.6)</text>
            <text x="16" y="85" fill="#71717a" fontSize="10">
              Puertos: {openPortsCount} → 12 post-hardening
            </text>
          </g>

          {/* NODE 3: Suricata IDS */}
          <g transform="translate(708, 46)">
            <rect
              width="218"
              height="102"
              rx="10"
              fill="#141418"
              stroke={alerts.total_alerts > 0 ? "#8b5cf6" : "rgba(255,255,255,0.12)"}
              strokeWidth="1.4"
            />
            <circle cx="18" cy="22" r="4" fill={containers.suricata ? "#10b981" : "#f59e0b"} />
            <text x="30" y="26" fill="#fafafa" fontSize="12" fontWeight="600">fc-suricata</text>
            <text x="142" y="26" fill="#38bdf8" fontSize="10" fontFamily="monospace">BLUE TEAM</text>
            <text x="16" y="48" fill="#a1a1aa" fontSize="11" fontFamily="monospace">Suricata 7.0.7 · eve.json</text>
            <text x="16" y="68" fill={backdoorHits > 0 ? "#fca5a5" : "#71717a"} fontSize="10" fontFamily="monospace">
              1524:{backdoorHits} · UA:{uaHits} · Beh:{behHits}
            </text>
            <text x="16" y="85" fill="#71717a" fontSize="10">
              Total alertas: {alerts.total_alerts} ({alerts.mode === "live" ? "live" : "offline"})
            </text>
          </g>
        </svg>
      </div>
    </div>
  );
}
