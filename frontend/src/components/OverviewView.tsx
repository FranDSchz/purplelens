import {
  ArrowRight,
  AlertTriangle,
  Crosshair,
  Grid3x3,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type {
  AlertsPayload,
  AppView,
  BrandContext,
  FullStateResponse,
  InspectorItem,
} from "../types";

interface OverviewViewProps {
  state: FullStateResponse;
  alerts: AlertsPayload;
  brandContext: BrandContext;
  onNavigate: (view: AppView) => void;
  onInspect: (item: InspectorItem) => void;
}

function RiskGauge({
  score,
  label,
  grade,
  tone,
}: {
  score: number;
  label: string;
  grade: string;
  tone: "critical" | "controlled";
}) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 0.75; // 270 degree gauge
  const arcLength = circumference * arcFraction;
  const filledLength = arcLength * (Math.min(100, Math.max(0, score)) / 100);
  const strokeColor = tone === "critical" ? "#ef4444" : "#10b981";

  return (
    <div className="flex flex-col items-center">
      <div className="relative w-36 h-32 flex items-center justify-center">
        <svg viewBox="0 0 140 130" className="w-36 h-32 overflow-visible">
          <g transform="rotate(135 70 70)">
            <circle
              cx="70"
              cy="70"
              r={radius}
              fill="none"
              stroke="rgba(255,255,255,0.08)"
              strokeWidth="10"
              strokeDasharray={`${arcLength} ${circumference}`}
              strokeLinecap="round"
            />
            <circle
              cx="70"
              cy="70"
              r={radius}
              fill="none"
              stroke={strokeColor}
              strokeWidth="10"
              strokeDasharray={`${filledLength} ${circumference}`}
              strokeLinecap="round"
              className="transition-all duration-700"
            />
          </g>
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-2">
          <span className="text-3xl font-bold tracking-tight tabular-nums text-zinc-50">{score}</span>
          <span className="text-[10px] uppercase tracking-wider text-zinc-500">/ 100</span>
        </div>
      </div>
      <div className="text-center -mt-2">
        <div className="text-xs font-medium text-zinc-300">{label}</div>
        <span
          className={`inline-flex items-center gap-1 mt-1 text-[11px] font-medium px-2 py-0.5 rounded-full ${
            tone === "critical"
              ? "bg-red-500/10 text-red-400 border border-red-500/20"
              : "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
          }`}
        >
          <span className={`w-1.5 h-1.5 rounded-full ${tone === "critical" ? "bg-red-400" : "bg-emerald-400"}`} />
          {grade}
        </span>
      </div>
    </div>
  );
}

export function OverviewView({
  state,
  alerts,
  brandContext,
  onNavigate,
  onInspect,
}: OverviewViewProps) {
  const { funnel, risk_scores, hardening, confirmed_findings } = state.data;
  const top3 = confirmed_findings.slice(0, 3);
  const mitigatedCount = hardening.checks.filter((c) => c.mitigated).length;

  return (
    <div className="space-y-6">
      {/* Header banner */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 text-xs text-violet-400 font-medium mb-1">
            <span className="w-1.5 h-1.5 rounded-full bg-violet-400" />
            {brandContext === "academic"
              ? "Fundamentos de Ciberseguridad · UTN FRRe · Defensa TP3 (Grupo 5)"
              : "Purple Team Vulnerability Management & Detection Telemetry"}
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-50">
            Postura de Exposición y Cobertura de Detección
          </h1>
          <p className="text-sm text-zinc-400 mt-1">
            Objetivo aislado <code className="text-xs px-1.5 py-0.5 rounded bg-white/[0.06] text-zinc-200">10.10.10.20</code> ·
            Sensor pasivo <code className="text-xs px-1.5 py-0.5 rounded bg-white/[0.06] text-zinc-200">Suricata 7.0.7</code> ·
            Enriquecimiento real <span className="text-zinc-300">CISA KEV + FIRST EPSS</span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => onNavigate("workbench")}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-violet-600 hover:bg-violet-500 text-white transition-colors"
          >
            <Terminal className="w-3.5 h-3.5" />
            Abrir Workbench en Vivo
          </button>
          <button
            onClick={() => onNavigate("triage")}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-white/[0.05] hover:bg-white/[0.09] text-zinc-200 border border-white/[0.08] transition-colors"
          >
            <Crosshair className="w-3.5 h-3.5" />
            Explorar CVSS × EPSS
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Superficie de Puertos</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold tabular-nums text-zinc-50">
              {hardening.open_ports_before} → {hardening.open_ports_after ?? "—"}
            </span>
            <span className="text-xs font-medium text-emerald-400 tabular-nums">
              -{hardening.ports_closed_delta} cerrados
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            {mitigatedCount}/{hardening.checks.length} controles verificados por re-escaneo
          </div>
        </div>

        <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Ruido CVE (vulners ≥ 7.0)</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold tabular-nums text-zinc-50">{funnel.unique_cves_cvss7}</span>
            <span className="text-xs text-zinc-400 tabular-nums">
              {funnel.in_cisa_kev} KEV · {funnel.high_epss_50plus} EPSS≥50%
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            Deduplicados de {funnel.raw_cve_occurrences} menciones brutas
          </div>
        </div>

        <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Hallazgos Confirmados</span>
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold tabular-nums text-zinc-50">
              {funnel.confirmed_active_findings}
            </span>
            <span className="text-xs font-medium text-red-400">2 críticos sin CVE</span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            Verificados por NSE propio + comprobación activa
          </div>
        </div>

        <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Telemetría Suricata IDS</span>
            <Radar className="w-4 h-4 text-sky-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-semibold tabular-nums text-zinc-50">{alerts.total_alerts}</span>
            <span className="text-xs text-sky-400">
              {alerts.mode === "live" ? "en vivo" : "snapshot offline"}
            </span>
          </div>
          <div className="mt-1 text-xs text-zinc-500">
            {state.mitre.summary.ids_triggered}/{state.mitre.summary.total_techniques} técnicas MITRE cubiertas
          </div>
        </div>
      </div>

      {/* Risk Gauge Card + Quick Modules */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 rounded-xl bg-[#111114] border border-white/[0.08] p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Exposure Risk Score · Antes vs. Después</h2>
              <p className="text-xs text-zinc-500 mt-0.5">
                Cálculo determinista sobre exposiciones confirmadas, puertos críticos y densidad KEV/EPSS
              </p>
            </div>
            <span className="text-xs font-semibold tabular-nums px-2.5 py-1 rounded-md bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              -{risk_scores.reduction_pct}% riesgo
            </span>
          </div>

          <div className="flex flex-col sm:flex-row items-center justify-around gap-4 py-2">
            <RiskGauge
              score={risk_scores.before_score}
              label="Estado Inicial Auditado"
              grade={risk_scores.before_grade}
              tone="critical"
            />
            <div className="flex flex-col items-center gap-1 text-zinc-500">
              <ArrowRight className="w-6 h-6 text-violet-400" />
              <span className="text-[11px] font-mono">-{risk_scores.reduction_points} pts</span>
            </div>
            <RiskGauge
              score={risk_scores.after_score}
              label="Post-Hardening Verificado"
              grade={risk_scores.after_grade}
              tone="controlled"
            />
          </div>

          <div className="mt-4 pt-3.5 border-t border-white/[0.06] text-xs text-zinc-400 flex items-center justify-between gap-3">
            <span>{risk_scores.residual_note}</span>
            <button
              onClick={() => onNavigate("hardening")}
              className="text-violet-400 hover:text-violet-300 font-medium whitespace-nowrap"
            >
              Ver matriz completa →
            </button>
          </div>
        </div>

        {/* Coverage Snapshot */}
        <div className="xl:col-span-5 rounded-xl bg-[#111114] border border-white/[0.08] p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Arquitectura de Defensa Validada</h2>
            <p className="text-xs text-zinc-500 mt-0.5">
              Ciclo completo Red Team → Triage → Blue Team → Remediación
            </p>

            <div className="mt-4 space-y-2.5">
              {[
                {
                  title: "Detección Out-of-Band & Anti-Evasión",
                  meta: "Suricata 7.0.7 · 5 reglas (firmas + comportamental 404/SYN)",
                  view: "workbench" as AppView,
                  icon: Terminal,
                },
                {
                  title: "Matriz MITRE ATT&CK Mapeada",
                  meta: `${state.mitre.summary.total_techniques} técnicas · ${state.mitre.summary.host_blindspots} puntos ciegos de host cubiertos por IDS`,
                  view: "mitre" as AppView,
                  icon: Grid3x3,
                },
                {
                  title: "Hardening Verificado + Hallazgo PAM",
                  meta: "Bloqueo real en inetd, vsftpd + pam_ftp.so, MySQL, PostgreSQL, Postfix",
                  view: "hardening" as AppView,
                  icon: ShieldCheck,
                },
              ].map((row) => {
                const Icon = row.icon;
                return (
                  <button
                    key={row.title}
                    onClick={() => onNavigate(row.view)}
                    className="w-full text-left flex items-center justify-between gap-3 p-3 rounded-lg bg-white/[0.02] hover:bg-white/[0.05] border border-white/[0.06] transition-colors group"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <Icon className="w-4 h-4 text-violet-400 mt-0.5 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-zinc-100">{row.title}</div>
                        <div className="text-[11px] text-zinc-500 truncate">{row.meta}</div>
                      </div>
                    </div>
                    <ArrowRight className="w-3.5 h-3.5 text-zinc-600 group-hover:text-zinc-300 shrink-0 transition-colors" />
                  </button>
                );
              })}
            </div>
          </div>

          {brandContext === "academic" && (
            <div className="mt-4 pt-3 border-t border-white/[0.06] text-[11px] text-zinc-500">
              Integrantes Grupo 5: {state.data.group.members.join(" · ")}
            </div>
          )}
        </div>
      </div>

      {/* Top 3 Priority Queue (Clickable -> Slide-Over Drawer) */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              Cola de Prioridad Top 3 {brandContext === "academic" ? "· Punto 14" : ""}
            </h2>
            <p className="text-xs text-zinc-500 mt-0.5">
              Ordenamiento basado en riesgo real: CISA KEV → EPSS alto → Confirmado y expuesto → CVSS · Clic para inspeccionar
            </p>
          </div>
          <span className="text-[11px] text-zinc-500">Clic en cualquier tarjeta para abrir el Inspector</span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3.5">
          {top3.map((finding) => (
            <button
              key={finding.rank}
              onClick={() => onInspect({ kind: "finding", data: finding })}
              className="text-left rounded-xl bg-[#16161a] hover:bg-[#1b1b20] border border-white/[0.08] hover:border-violet-500/40 p-4 transition-all group"
            >
              <div className="flex items-center justify-between gap-2 mb-2.5">
                <span
                  className={`inline-flex items-center gap-1.5 text-[11px] font-semibold px-2 py-0.5 rounded-md ${
                    finding.rank <= 2
                      ? "bg-red-500/12 text-red-400 border border-red-500/20"
                      : "bg-amber-500/12 text-amber-300 border border-amber-500/20"
                  }`}
                >
                  P{finding.rank} · {finding.cvss} CVSS
                </span>
                <span className="font-mono text-[11px] text-zinc-400">{finding.port}</span>
              </div>
              <h3 className="text-sm font-semibold text-zinc-100 group-hover:text-violet-300 transition-colors">
                {finding.title}
              </h3>
              <div className="mt-1 font-mono text-[11px] text-zinc-400">
                {finding.id_ref}
                {finding.epss ? ` · EPSS ${finding.epss.toFixed(1)}%` : ""}
              </div>
              <p className="mt-2.5 text-xs text-zinc-400 leading-relaxed line-clamp-3">{finding.why_top}</p>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
