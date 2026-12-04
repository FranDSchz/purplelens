import { useMemo, useState } from "react";
import { Download, Info, Search, Sparkles } from "lucide-react";
import type { BrandContext, CveRecord, FullStateResponse, InspectorItem } from "../types";
import { downloadAuditJson, downloadCvesCsv } from "../lib/dataClient";

interface TriageViewProps {
  state: FullStateResponse;
  brandContext: BrandContext;
  onInspect: (item: InspectorItem) => void;
}

interface ScatterPoint {
  id: string;
  label: string;
  service: string;
  cvss: number;
  epss: number;
  kind: "confirmed" | "kev" | "high_epss" | "probable";
  payload: InspectorItem;
}

export function TriageView({ state, brandContext, onInspect }: TriageViewProps) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<"all" | "kev" | "epss50" | "cvss9">("all");
  const [hovered, setHovered] = useState<ScatterPoint | null>(null);

  const { cves, funnel, service_cve_distribution, confirmed_findings, enrichment_meta } = state.data;

  const scatterPoints = useMemo<ScatterPoint[]>(() => {
    const pts: ScatterPoint[] = [];

    // Plot CVEs from vulners
    cves.forEach((c) => {
      const epssVal = c.epss ?? 0;
      const kind: ScatterPoint["kind"] = c.in_kev
        ? "kev"
        : epssVal >= 50
          ? "high_epss"
          : "probable";
      pts.push({
        id: c.cve,
        label: c.cve,
        service: c.service_label,
        cvss: Math.min(10, Math.max(7, c.cvss)),
        epss: Math.min(100, Math.max(0, epssVal)),
        kind,
        payload: { kind: "cve", data: c },
      });
    });

    // Plot the 2 confirmed critical non-CVE exposures at top-right (CVSS 9.8, 100% exploitable now)
    confirmed_findings.slice(0, 2).forEach((f, idx) => {
      pts.push({
        id: `confirmed-${f.rank}`,
        label: `${f.port} · ${f.title}`,
        service: f.service,
        cvss: f.cvss - idx * 0.14,
        epss: 99 - idx * 3,
        kind: "confirmed",
        payload: { kind: "finding", data: f },
      });
    });

    return pts;
  }, [cves, confirmed_findings]);

  const filteredCves = useMemo<CveRecord[]>(() => {
    const q = search.trim().toLowerCase();
    return cves.filter((c) => {
      if (filter === "kev" && !c.in_kev) return false;
      if (filter === "epss50" && (c.epss === null || c.epss < 50)) return false;
      if (filter === "cvss9" && c.cvss < 9.0) return false;
      if (q && !`${c.cve} ${c.service} ${c.service_label}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [cves, search, filter]);

  const serviceEntries = Object.entries(service_cve_distribution);
  const maxSvc = Math.max(1, ...serviceEntries.map(([, n]) => n));

  // SVG Scatter geometry
  const W = 680;
  const H = 290;
  const padL = 52;
  const padR = 24;
  const padT = 20;
  const padB = 38;
  const innerW = W - padL - padR;
  const innerH = H - padT - padB;
  const xFor = (cvss: number) => padL + ((cvss - 6.8) / 3.4) * innerW;
  const yFor = (epss: number) => padT + innerH - (epss / 105) * innerH;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-50">
            Risk-Based Vulnerability Triage {brandContext === "academic" ? "· Puntos 3 a 6 y 13–14" : ""}
          </h1>
          <p className="text-xs text-zinc-400 mt-0.5">
            CISA KEV ({enrichment_meta.kev_catalog_size} entradas) + FIRST EPSS ({enrichment_meta.epss_matched} CVEs) ·
            Separando el ruido por versión de las exposiciones reales confirmadas
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => downloadCvesCsv(filteredCves)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white/[0.04] hover:bg-white/[0.08] text-zinc-200 border border-white/[0.08]"
          >
            <Download className="w-3.5 h-3.5" />
            Exportar CSV
          </button>
          <button
            onClick={() => downloadAuditJson(state.data)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white/[0.04] hover:bg-white/[0.08] text-zinc-200 border border-white/[0.08]"
          >
            <Download className="w-3.5 h-3.5" />
            Exportar JSON
          </button>
        </div>
      </div>

      {/* 4-Stage Funnel Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          { step: "01 · Ruido bruto (vulners)", value: funnel.unique_cves_cvss7, sub: `${funnel.raw_cve_occurrences} menciones ≥ 7.0`, tone: "text-zinc-100" },
          { step: "02 · Señal KEV / EPSS ≥50%", value: `${funnel.in_cisa_kev} / ${funnel.high_epss_50plus}`, sub: "Cruce oficial CISA + FIRST", tone: "text-violet-300" },
          { step: "03 · Confirmados activos", value: funnel.confirmed_active_findings, sub: "Incluye 2 críticos SIN CVE", tone: "text-amber-300" },
          { step: "04 · Top 3 Accionable", value: funnel.top_priority_count, sub: "1524 → MySQL → vsftpd", tone: "text-red-400" },
        ].map((f) => (
          <div key={f.step} className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
            <div className="text-[11px] font-mono text-zinc-500">{f.step}</div>
            <div className={`text-2xl font-bold tabular-nums mt-1 ${f.tone}`}>{f.value}</div>
            <div className="text-xs text-zinc-500 mt-0.5">{f.sub}</div>
          </div>
        ))}
      </div>

      {/* Scatter Plot CVSS x EPSS + Service Distribution */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-8 rounded-xl bg-[#111114] border border-white/[0.08] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Matriz de Priorización · CVSS vs. EPSS (%)</h2>
              <p className="text-xs text-zinc-500">
                Hacé clic en cualquier punto para abrir el Inspector · El cuadrante superior derecho concentra la prioridad máxima
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full bg-red-500 ring-2 ring-red-500/30" />Confirmado SIN CVE</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2.5 h-2.5 rotate-45 bg-violet-400" />CISA KEV</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-amber-400" />EPSS ≥ 50%</span>
              <span className="inline-flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-zinc-500" />Probable</span>
            </div>
          </div>

          <div className="relative w-full overflow-x-auto">
            <svg viewBox={`0 0 ${W} ${H}`} className="w-full min-w-[540px] h-[290px]">
              {/* Priority Quadrant shading: CVSS >= 8.5, EPSS >= 50% */}
              <rect
                x={xFor(8.5)}
                y={yFor(104)}
                width={xFor(10.15) - xFor(8.5)}
                height={yFor(50) - yFor(104)}
                fill="rgba(239, 68, 68, 0.06)"
                stroke="rgba(239, 68, 68, 0.18)"
                strokeDasharray="4 4"
                rx="4"
              />
              <text x={xFor(8.58)} y={yFor(54)} fill="#f87171" fontSize="9.5" fontFamily="monospace" opacity="0.85">
                ZONA DE PRIORIDAD INMEDIATA
              </text>

              {/* Horizontal grid lines (EPSS) */}
              {[0, 25, 50, 75, 100].map((v) => (
                <g key={v}>
                  <line x1={padL} y1={yFor(v)} x2={W - padR} y2={yFor(v)} stroke="rgba(255,255,255,0.06)" />
                  <text x={padL - 8} y={yFor(v) + 3} textAnchor="end" fill="#71717a" fontSize="10" fontFamily="monospace">
                    {v}%
                  </text>
                </g>
              ))}

              {/* Vertical grid lines (CVSS) */}
              {[7, 8, 9, 10].map((v) => (
                <g key={v}>
                  <line x1={xFor(v)} y1={padT} x2={xFor(v)} y2={H - padB} stroke="rgba(255,255,255,0.06)" />
                  <text x={xFor(v)} y={H - padB + 16} textAnchor="middle" fill="#71717a" fontSize="10" fontFamily="monospace">
                    {v.toFixed(1)}
                  </text>
                </g>
              ))}

              {/* Axis labels */}
              <text x={padL + innerW / 2} y={H - 6} textAnchor="middle" fill="#a1a1aa" fontSize="10.5">
                CVSS Base Score (Severidad Técnica)
              </text>
              <text
                x={14}
                y={padT + innerH / 2}
                textAnchor="middle"
                fill="#a1a1aa"
                fontSize="10.5"
                transform={`rotate(-90 14 ${padT + innerH / 2})`}
              >
                EPSS (%)
              </text>

              {/* Data points */}
              {scatterPoints.map((pt) => {
                const cx = xFor(pt.cvss);
                const cy = yFor(pt.epss);
                const isHover = hovered?.id === pt.id;

                if (pt.kind === "kev") {
                  return (
                    <g
                      key={pt.id}
                      transform={`translate(${cx}, ${cy})`}
                      className="cursor-pointer"
                      onMouseEnter={() => setHovered(pt)}
                      onMouseLeave={() => setHovered(null)}
                      onClick={() => onInspect(pt.payload)}
                    >
                      <rect
                        x={-5.5}
                        y={-5.5}
                        width={11}
                        height={11}
                        transform="rotate(45)"
                        fill="#a78bfa"
                        stroke="#ffffff"
                        strokeWidth={isHover ? 1.8 : 0.8}
                      />
                    </g>
                  );
                }

                if (pt.kind === "confirmed") {
                  return (
                    <g
                      key={pt.id}
                      className="cursor-pointer"
                      onMouseEnter={() => setHovered(pt)}
                      onMouseLeave={() => setHovered(null)}
                      onClick={() => onInspect(pt.payload)}
                    >
                      <circle cx={cx} cy={cy} r={11} fill="rgba(239,68,68,0.18)" />
                      <circle cx={cx} cy={cy} r={6} fill="#ef4444" stroke="#ffffff" strokeWidth={1.4} />
                    </g>
                  );
                }

                return (
                  <circle
                    key={pt.id}
                    cx={cx}
                    cy={cy}
                    r={isHover ? 6.5 : pt.kind === "high_epss" ? 4.5 : 3.1}
                    fill={pt.kind === "high_epss" ? "#f59e0b" : "#52525b"}
                    fillOpacity={pt.kind === "high_epss" ? 0.9 : 0.65}
                    stroke={isHover ? "#ffffff" : "none"}
                    strokeWidth={1.5}
                    className="cursor-pointer transition-all"
                    onMouseEnter={() => setHovered(pt)}
                    onMouseLeave={() => setHovered(null)}
                    onClick={() => onInspect(pt.payload)}
                  />
                );
              })}
            </svg>

            {/* Hover info bar */}
            <div className="mt-2 min-h-[28px] px-3 py-1.5 rounded-lg bg-white/[0.02] border border-white/[0.06] text-xs flex items-center justify-between gap-2">
              {hovered ? (
                <>
                  <span className="font-mono text-zinc-100 truncate">
                    <strong>{hovered.label}</strong> · {hovered.service}
                  </span>
                  <span className="font-mono text-zinc-300 tabular-nums shrink-0">
                    CVSS {hovered.cvss.toFixed(1)} · EPSS {hovered.epss.toFixed(1)}% · clic para inspeccionar
                  </span>
                </>
              ) : (
                <span className="text-zinc-500 flex items-center gap-1.5">
                  <Sparkles className="w-3.5 h-3.5 text-violet-400" />
                  Pasá el cursor o hacé clic sobre cualquier punto del gráfico para ver evidencia completa en el Inspector.
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Service Concentration + Key Analytical Insights */}
        <div className="xl:col-span-4 flex flex-col gap-4">
          <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
            <h3 className="text-sm font-semibold text-zinc-100 mb-3">Concentración por Servicio</h3>
            <div className="space-y-2.5">
              {serviceEntries.map(([svc, count], idx) => {
                const pct = Math.max(4, Math.round((count / maxSvc) * 100));
                return (
                  <div key={svc} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-zinc-300 truncate pr-2">{svc}</span>
                      <span className="font-mono tabular-nums text-zinc-400">{count}</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          idx === 0 ? "bg-violet-500" : idx === 1 ? "bg-amber-500" : "bg-zinc-500"
                        }`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4 space-y-2.5 flex-1">
            <h3 className="text-sm font-semibold text-zinc-100 flex items-center gap-1.5">
              <Info className="w-4 h-4 text-violet-400" />
              Hallazgos Clave del Triage
            </h3>
            <div className="text-xs text-zinc-400 space-y-2.5 leading-relaxed">
              <p>
                <strong className="text-zinc-200">CVE-2012-1823 (php-cgi):</strong> comprobación activa negativa porque Apache usa <code className="text-zinc-200">mod_php</code>, no CGI.
              </p>
              <p>
                <strong className="text-zinc-200">Paradoja vsftpd (CVE-2011-2523):</strong> EPSS ~97,7% pero KEV = No (tráfico masivo en escáneres/honeypots, pero no amenaza activa empresarial actual).
              </p>
              <p>
                <strong className="text-zinc-200">Falso positivo en KEV (CVE-2021-40438):</strong> <code className="text-zinc-200">vulners</code> lo marca con EPSS 99,99% sobre Apache 2.2.8, pero afecta a <code className="text-zinc-200">mod_proxy</code> en Apache 2.4.48. Validar siempre versión/módulo.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Filterable CVE Explorer Table */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] overflow-hidden">
        <div className="p-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-zinc-100">
              Explorador Completo de CVEs Enriquecidos ({filteredCves.length} / {cves.length})
            </h3>
            <p className="text-xs text-zinc-500">Clic en cualquier fila para abrir el Slide-Over Inspector</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Buscar CVE o servicio..."
                className="pl-8 pr-3 py-1.5 rounded-lg text-xs bg-[#09090b] border border-white/[0.1] text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-violet-500/60"
              />
            </div>
            <div className="inline-flex rounded-lg bg-[#09090b] border border-white/[0.1] p-0.5 text-xs">
              {(
                [
                  ["all", "Todos"],
                  ["kev", "CISA KEV"],
                  ["epss50", "EPSS ≥50%"],
                  ["cvss9", "CVSS ≥9"],
                ] as const
              ).map(([val, label]) => (
                <button
                  key={val}
                  onClick={() => setFilter(val)}
                  className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                    filter === val ? "bg-violet-600 text-white" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="overflow-x-auto max-h-[380px]">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-[#0d0d10] border-b border-white/[0.08] text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="py-2.5 px-4 font-semibold">CVE</th>
                <th className="py-2.5 px-4 font-semibold">Servicio</th>
                <th className="py-2.5 px-4 font-semibold">CVSS</th>
                <th className="py-2.5 px-4 font-semibold">CISA KEV</th>
                <th className="py-2.5 px-4 font-semibold">EPSS</th>
                <th className="py-2.5 px-4 font-semibold">Percentil</th>
                <th className="py-2.5 px-4 font-semibold">Clasificación</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {filteredCves.slice(0, 120).map((c) => (
                <tr
                  key={c.cve}
                  onClick={() => onInspect({ kind: "cve", data: c })}
                  className="hover:bg-white/[0.03] cursor-pointer transition-colors"
                >
                  <td className="py-2.5 px-4 font-mono font-medium text-zinc-100">{c.cve}</td>
                  <td className="py-2.5 px-4 text-zinc-300">{c.service_label}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums font-semibold text-zinc-100">
                    {c.cvss.toFixed(1)}
                  </td>
                  <td className="py-2.5 px-4">
                    {c.in_kev ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-violet-500/15 text-violet-300 border border-violet-500/30">
                        KEV
                      </span>
                    ) : (
                      <span className="text-zinc-600">—</span>
                    )}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums">
                    <span
                      className={
                        c.epss !== null && c.epss >= 50
                          ? "text-amber-300 font-semibold"
                          : "text-zinc-400"
                      }
                    >
                      {c.epss !== null ? `${c.epss.toFixed(2)}%` : "N/D"}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-zinc-500">
                    {c.epss_percentile !== null ? `${c.epss_percentile.toFixed(1)}%` : "—"}
                  </td>
                  <td className="py-2.5 px-4">
                    <span className="inline-flex items-center gap-1.5 text-zinc-400">
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          c.in_kev
                            ? "bg-violet-400"
                            : c.epss !== null && c.epss >= 50
                              ? "bg-amber-400"
                              : "bg-zinc-600"
                        }`}
                      />
                      {c.in_kev
                        ? "KEV · Validar versión"
                        : c.epss !== null && c.epss >= 50
                          ? "EPSS Alto"
                          : "Probable por versión"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
