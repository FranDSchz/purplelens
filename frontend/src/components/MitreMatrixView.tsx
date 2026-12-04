import { CheckCircle2, Eye, EyeOff, Radar, ShieldCheck } from "lucide-react";
import type { BrandContext, MitreMatrix } from "../types";

interface MitreMatrixViewProps {
  mitre: MitreMatrix;
  brandContext: BrandContext;
}

export function MitreMatrixView({ mitre, brandContext }: MitreMatrixViewProps) {
  const { tactics, techniques, summary } = mitre;

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-50">
            Matriz de Cobertura MITRE ATT&amp;CK
          </h1>
          <p className="text-xs text-zinc-400 mt-0.5">
            Correlación entre técnicas ejercitadas en laboratorio, visibilidad en logs del host, reglas Suricata IDS y controles de mitigación
          </p>
        </div>
      </div>

      {/* Summary strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          { label: "Técnicas Mapeadas", value: summary.total_techniques, sub: `${tactics.length} tácticas ATT&CK`, tone: "text-zinc-100" },
          { label: "Puntos Ciegos de Host", value: summary.host_blindspots, sub: "0 visibilidad en logs locales", tone: "text-red-400" },
          { label: "Cobertura Suricata IDS", value: `${summary.ids_triggered}/${summary.ids_covered}`, sub: "Reglas disparadas y verificadas", tone: "text-violet-300" },
          { label: "Técnicas Mitigadas", value: `${summary.hardening_mitigated}/${summary.total_techniques}`, sub: "Controles post-hardening OK", tone: "text-emerald-400" },
        ].map((item) => (
          <div key={item.label} className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
            <div className="text-xs text-zinc-400">{item.label}</div>
            <div className={`text-2xl font-bold tabular-nums mt-1 ${item.tone}`}>{item.value}</div>
            <div className="text-[11px] text-zinc-500 mt-0.5">{item.sub}</div>
          </div>
        ))}
      </div>

      {/* 5-Column ATT&CK Matrix */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3.5">
        {tactics.map((tactic) => {
          const cols = techniques.filter((t) => t.tactic_id === tactic.id);
          return (
            <div
              key={tactic.id}
              className="rounded-xl bg-[#111114] border border-white/[0.08] flex flex-col overflow-hidden"
            >
              <div className="px-3.5 py-3 bg-[#151519] border-b border-white/[0.08]">
                <div className="font-mono text-[10px] text-violet-400">{tactic.id}</div>
                <div className="text-xs font-semibold text-zinc-100 mt-0.5">{tactic.name}</div>
                <div className="text-[11px] text-zinc-500">{tactic.label_es}</div>
              </div>

              <div className="p-3 space-y-3 flex-1">
                {cols.map((tech) => (
                  <div
                    key={tech.technique_id}
                    className="rounded-lg bg-[#18181c] border border-white/[0.08] p-3 space-y-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-zinc-200">
                        {tech.technique_id}
                      </span>
                      {brandContext === "academic" && (
                        <span className="text-[10px] text-zinc-500">{tech.academic_ref}</span>
                      )}
                    </div>

                    <div className="text-xs font-semibold text-zinc-100 leading-snug">{tech.name}</div>
                    <p className="text-[11px] text-zinc-400 leading-relaxed">{tech.lab_activity}</p>

                    {/* Triple layer coverage badges */}
                    <div className="pt-2 border-t border-white/[0.06] space-y-1.5 text-[11px]">
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-zinc-500 flex items-center gap-1">
                          {tech.host_log_visibility === "none" ? (
                            <EyeOff className="w-3 h-3 text-red-400" />
                          ) : (
                            <Eye className="w-3 h-3 text-amber-300" />
                          )}
                          Log local
                        </span>
                        <span
                          className={
                            tech.host_log_visibility === "none"
                              ? "text-red-400 font-medium"
                              : tech.host_log_visibility === "partial"
                                ? "text-amber-300 font-medium"
                                : "text-emerald-400 font-medium"
                          }
                        >
                          {tech.host_log_visibility === "none"
                            ? "Punto ciego"
                            : tech.host_log_visibility === "partial"
                              ? "Parcial"
                              : "Completo"}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-1">
                        <span className="text-zinc-500 flex items-center gap-1">
                          <Radar className="w-3 h-3 text-violet-400" />
                          Suricata
                        </span>
                        <span className="font-mono text-violet-300 tabular-nums">
                          {tech.suricata_sids.map((s) => s.slice(-4)).join(",")} ({tech.alert_hits})
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-1">
                        <span className="text-zinc-500 flex items-center gap-1">
                          <ShieldCheck className="w-3 h-3 text-emerald-400" />
                          Hardening
                        </span>
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-medium tabular-nums">
                          <CheckCircle2 className="w-3 h-3" />
                          {tech.mitigated_controls}
                        </span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
