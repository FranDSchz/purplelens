import type { BrandContext, FullStateResponse } from "../types";

interface AuditReportViewProps {
  state: FullStateResponse;
  brandContext: BrandContext;
}

/**
 * Dedicated clean Light-Theme Printable Audit Report.
 * Hidden on screen; automatically rendered cleanly on window.print() -> Save as PDF.
 */
export function AuditReportView({ state, brandContext }: AuditReportViewProps) {
  const { risk_scores, funnel, hardening, confirmed_findings, executive_summary, group } = state.data;

  return (
    <div className="hidden print-only bg-white text-zinc-900 p-2 text-xs leading-relaxed">
      {/* Header */}
      <div className="border-b-2 border-zinc-900 pb-3 mb-5 flex justify-between items-end">
        <div>
          <div className="text-[10px] uppercase tracking-widest text-violet-700 font-bold">
            PurpleLens v{state.version} · Informe Técnico y Ejecutivo de Auditoría
          </div>
          <h1 className="text-xl font-bold text-zinc-950 mt-0.5">
            Evaluación de Vulnerabilidades, Detección IDS y Remediación Verificada
          </h1>
          {brandContext === "academic" && (
            <div className="text-[11px] text-zinc-600 mt-1">
              {group.course} · {group.name} ({group.members.join("; ")})
            </div>
          )}
        </div>
        <div className="text-right font-mono text-[10px] text-zinc-600">
          <div>Objetivo: 10.10.10.20 (Metasploitable 2)</div>
          <div>Fecha: {new Date().toLocaleDateString("es-AR")}</div>
        </div>
      </div>

      {/* Executive Summary */}
      <section className="mb-5">
        <h2 className="text-sm font-bold uppercase tracking-wider text-zinc-900 border-b border-zinc-300 pb-1 mb-2">
          1. Resumen Ejecutivo para Gerencia
        </h2>
        <div className="space-y-1.5 bg-zinc-50 border border-zinc-200 rounded p-3">
          {executive_summary.lines.map((line, i) => (
            <p key={i} className="text-zinc-800">{line}</p>
          ))}
        </div>
        <div className="grid grid-cols-4 gap-2 mt-3 text-center">
          <div className="border border-zinc-300 rounded p-2">
            <div className="text-[10px] text-zinc-500">Risk Score Antes</div>
            <div className="text-base font-bold text-red-700">{risk_scores.before_score}/100</div>
          </div>
          <div className="border border-zinc-300 rounded p-2">
            <div className="text-[10px] text-zinc-500">Risk Score Después</div>
            <div className="text-base font-bold text-emerald-700">{risk_scores.after_score}/100 (-{risk_scores.reduction_pct}%)</div>
          </div>
          <div className="border border-zinc-300 rounded p-2">
            <div className="text-[10px] text-zinc-500">Superficie TCP</div>
            <div className="text-base font-bold">{hardening.open_ports_before} → {hardening.open_ports_after}</div>
          </div>
          <div className="border border-zinc-300 rounded p-2">
            <div className="text-[10px] text-zinc-500">Triage CVE ≥ 7.0</div>
            <div className="text-base font-bold">{funnel.unique_cves_cvss7} ({funnel.in_cisa_kev} KEV)</div>
          </div>
        </div>
      </section>

      {/* Top Findings */}
      <section className="mb-5">
        <h2 className="text-sm font-bold uppercase tracking-wider text-zinc-900 border-b border-zinc-300 pb-1 mb-2">
          2. Registro Priorizado de Hallazgos Confirmados
        </h2>
        <table className="w-full border-collapse text-[11px]">
          <thead>
            <tr className="bg-zinc-100 border-b border-zinc-300 text-left">
              <th className="p-1.5">#</th>
              <th className="p-1.5">Puerto / Servicio</th>
              <th className="p-1.5">Hallazgo</th>
              <th className="p-1.5">CVE / CWE</th>
              <th className="p-1.5">CVSS</th>
              <th className="p-1.5">Confirmación</th>
            </tr>
          </thead>
          <tbody>
            {confirmed_findings.map((f) => (
              <tr key={f.rank} className="border-b border-zinc-200">
                <td className="p-1.5 font-bold">{f.rank}</td>
                <td className="p-1.5 font-mono">{f.port} · {f.service}</td>
                <td className="p-1.5">{f.title}</td>
                <td className="p-1.5 font-mono">{f.id_ref}</td>
                <td className="p-1.5 font-bold">{f.cvss}</td>
                <td className="p-1.5">{f.confirmation}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* Hardening Verification */}
      <section className="mb-4">
        <h2 className="text-sm font-bold uppercase tracking-wider text-zinc-900 border-b border-zinc-300 pb-1 mb-2">
          3. Plan de Mitigación y Re-verificación (Antes vs. Después)
        </h2>
        <table className="w-full border-collapse text-[11px]">
          <thead>
            <tr className="bg-zinc-100 border-b border-zinc-300 text-left">
              <th className="p-1.5">Nivel</th>
              <th className="p-1.5">Puerto</th>
              <th className="p-1.5">Control Aplicado</th>
              <th className="p-1.5">Antes</th>
              <th className="p-1.5">Después (Verificado)</th>
            </tr>
          </thead>
          <tbody>
            {hardening.checks.map((c) => (
              <tr key={c.id} className="border-b border-zinc-200">
                <td className="p-1.5">{c.tier}</td>
                <td className="p-1.5 font-mono">{c.port}</td>
                <td className="p-1.5">{c.control}</td>
                <td className="p-1.5 text-red-700">{c.before_status}</td>
                <td className="p-1.5 text-emerald-700 font-semibold">{c.after_status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <footer className="pt-2 border-t border-zinc-300 text-[10px] text-zinc-500 flex justify-between">
        <span>Generado desde PurpleLens · Red aislada 10.10.10.0/24 (Ley 26.388)</span>
        <span>MITRE ATT&amp;CK: {state.mitre.summary.total_techniques} técnicas · Suricata 7.0.7 out-of-band</span>
      </footer>
    </div>
  );
}
