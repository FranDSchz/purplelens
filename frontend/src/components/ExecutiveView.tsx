import { ArrowRight, Printer, ShieldAlert, ShieldCheck } from "lucide-react";
import type { BrandContext, FullStateResponse } from "../types";

interface ExecutiveViewProps {
  state: FullStateResponse;
  brandContext: BrandContext;
  onExportPdf: () => void;
}

export function ExecutiveView({ state, brandContext, onExportPdf }: ExecutiveViewProps) {
  const { executive_summary, risk_scores, hardening } = state.data;

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <div className="text-xs font-mono uppercase tracking-wider text-violet-400">
            {brandContext === "academic"
              ? "Punto 16 · Resumen Ejecutivo para Gerencia (Sin Tecnicismos)"
              : "Executive Risk Brief · Non-Technical Summary"}
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-50 mt-1">
            Diagnóstico Ejecutivo del Servidor Auditado
          </h1>
        </div>
        <button
          onClick={onExportPdf}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-violet-600 hover:bg-violet-500 text-white transition-colors shrink-0"
        >
          <Printer className="w-4 h-4" />
          Exportar Informe PDF
        </button>
      </div>

      {/* Risk transition */}
      <div className="grid grid-cols-1 md:grid-cols-11 gap-3 items-center">
        <div className="md:col-span-5 rounded-xl bg-red-500/[0.08] border border-red-500/25 p-5">
          <div className="flex items-center gap-2 text-xs font-semibold text-red-400 uppercase tracking-wider">
            <ShieldAlert className="w-4 h-4" />
            Estado Inicial Detectado
          </div>
          <div className="text-3xl font-bold text-zinc-50 mt-2">
            CRÍTICO <span className="text-base font-mono text-red-300">({risk_scores.before_score}/100)</span>
          </div>
          <p className="text-xs text-zinc-300 mt-1.5">
            Control administrativo total del equipo y acceso a base de datos sin contraseña desde la red interna.
          </p>
        </div>

        <div className="md:col-span-1 flex justify-center">
          <ArrowRight className="w-6 h-6 text-violet-400 rotate-90 md:rotate-0" />
        </div>

        <div className="md:col-span-5 rounded-xl bg-emerald-500/[0.08] border border-emerald-500/25 p-5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400 uppercase tracking-wider">
            <ShieldCheck className="w-4 h-4" />
            Post-Contención y Hardening
          </div>
          <div className="text-3xl font-bold text-zinc-50 mt-2">
            CONTROLADO <span className="text-base font-mono text-emerald-300">({risk_scores.after_score}/100)</span>
          </div>
          <p className="text-xs text-zinc-300 mt-1.5">
            Accesos sin contraseña eliminados y superficie reducida de {hardening.open_ports_before} a {hardening.open_ports_after} puertos (-{risk_scores.reduction_pct}% exposición).
          </p>
        </div>
      </div>

      {/* The 3 executive lines */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-6 space-y-3.5">
        <div className="text-xs font-semibold uppercase tracking-wider text-zinc-500">
          Mensaje Clave para Dirección (3 Líneas)
        </div>
        {executive_summary.lines.map((line, i) => (
          <div
            key={i}
            className="flex items-start gap-3.5 p-4 rounded-lg bg-[#16161a] border border-white/[0.06]"
          >
            <span className="w-6 h-6 rounded-full bg-violet-600/25 text-violet-300 border border-violet-500/30 font-mono text-xs font-bold flex items-center justify-center shrink-0 mt-0.5">
              {i + 1}
            </span>
            <p className="text-sm text-zinc-100 leading-relaxed">{line}</p>
          </div>
        ))}
      </div>

      {/* 3 Pillars */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
        {[
          {
            title: "Qué está en riesgo",
            text: "El control completo del servidor, la confidencialidad e integridad de toda la base de datos y la continuidad de los servicios alojados.",
          },
          {
            title: "Qué tan grave es",
            text: "Crítico e inmediato: cualquier equipo en la misma red puede tomar privilegios totales en segundos, sin herramientas complejas.",
          },
          {
            title: "Qué hacer primero",
            text: "Cerrar hoy los accesos sin contraseña, aislar las bases de datos de la red y mantener monitoreo externo antes de planificar la migración.",
          },
        ].map((p) => (
          <div key={p.title} className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
            <h3 className="text-sm font-semibold text-zinc-100">{p.title}</h3>
            <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">{p.text}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
