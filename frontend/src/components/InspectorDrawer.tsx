import { ExternalLink, ShieldAlert, X } from "lucide-react";
import type { InspectorItem } from "../types";

interface InspectorDrawerProps {
  item: InspectorItem | null;
  onClose: () => void;
}

export function InspectorDrawer({ item, onClose }: InspectorDrawerProps) {
  if (!item) return null;

  return (
    <div className="no-print fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]" onClick={onClose}>
      <div
        className="w-full max-w-lg bg-[#111114] border-l border-white/[0.1] h-full overflow-y-auto p-6 shadow-2xl flex flex-col gap-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 pb-4 border-b border-white/[0.08]">
          <div>
            <div className="text-[11px] font-mono uppercase text-violet-400">
              {item.kind === "cve"
                ? "CVE Intelligence Inspector"
                : item.kind === "finding"
                  ? "Confirmed Finding Inspector"
                  : "Suricata IDS Event Inspector"}
            </div>
            <h2 className="text-lg font-semibold text-zinc-50 mt-1 leading-snug">
              {item.kind === "cve"
                ? item.data.cve
                : item.kind === "finding"
                  ? item.data.title
                  : `SID:${item.data.sid} · ${item.data.category}`}
            </h2>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-100 hover:bg-white/[0.06]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {item.kind === "cve" && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-3 gap-2.5">
              <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3">
                <div className="text-zinc-500">CVSS Score</div>
                <div className="text-xl font-bold tabular-nums text-zinc-100 mt-0.5">
                  {item.data.cvss.toFixed(1)}
                </div>
              </div>
              <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3">
                <div className="text-zinc-500">EPSS (30d)</div>
                <div className="text-xl font-bold tabular-nums text-amber-300 mt-0.5">
                  {item.data.epss !== null ? `${item.data.epss.toFixed(2)}%` : "N/D"}
                </div>
              </div>
              <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3">
                <div className="text-zinc-500">CISA KEV</div>
                <div className={`text-xl font-bold mt-0.5 ${item.data.in_kev ? "text-violet-300" : "text-zinc-500"}`}>
                  {item.data.in_kev ? "SÍ" : "No"}
                </div>
              </div>
            </div>

            <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3.5 space-y-2">
              <div className="flex justify-between">
                <span className="text-zinc-500">Servicio detectado</span>
                <span className="font-mono text-zinc-200">{item.data.service_label}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-zinc-500">Versión reportada</span>
                <span className="font-mono text-zinc-200">{item.data.version || "—"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-zinc-500">Percentil EPSS</span>
                <span className="font-mono text-zinc-200">
                  {item.data.epss_percentile !== null ? `Top ${(100 - item.data.epss_percentile).toFixed(1)}% (${item.data.epss_percentile.toFixed(1)}%)` : "—"}
                </span>
              </div>
            </div>

            {item.data.kev_info && (
              <div className="rounded-lg bg-violet-500/10 border border-violet-500/30 p-3.5 space-y-1.5">
                <div className="text-violet-300 font-semibold">Entrada oficial CISA KEV</div>
                <div className="text-zinc-200 font-medium">{item.data.kev_info.name}</div>
                <div className="text-zinc-400">
                  Vendor/Producto: {item.data.kev_info.vendor} · {item.data.kev_info.product} (agregado: {item.data.kev_info.date_added})
                </div>
                <div className="text-zinc-300 pt-1">
                  <strong>Acción requerida:</strong> {item.data.kev_info.action}
                </div>
              </div>
            )}

            <div className="rounded-lg bg-amber-500/[0.07] border border-amber-500/20 p-3.5 text-zinc-300 leading-relaxed">
              <strong>Nota metodológica de Triage:</strong> este CVE proviene de correlación pasiva por banner/CPE (<code>vulners</code>). Antes de asignarlo a remediación urgente, validar aplicabilidad real contra versión exacta y módulos activos del servidor.
            </div>

            <a
              href={`https://nvd.nist.gov/vuln/detail/${item.data.cve}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-violet-400 hover:text-violet-300 font-medium"
            >
              Ver referencia oficial en NVD ({item.data.cve})
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        )}

        {item.kind === "finding" && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center gap-2">
              <span className="px-2.5 py-1 rounded-md bg-red-500/15 text-red-300 border border-red-500/30 font-semibold">
                Prioridad #{item.data.rank} · CVSS {item.data.cvss} ({item.data.severity})
              </span>
              <span className="font-mono text-zinc-400">{item.data.port}</span>
            </div>

            <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3.5 space-y-2">
              <div className="flex justify-between gap-2">
                <span className="text-zinc-500">Servicio</span>
                <span className="text-zinc-200 font-medium">{item.data.service}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-zinc-500">Identificador</span>
                <span className="font-mono text-zinc-200">{item.data.id_ref}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-zinc-500">Confirmación</span>
                <span className="text-zinc-200 text-right">{item.data.confirmation}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-zinc-500">Archivo evidencia</span>
                <span className="font-mono text-violet-300">{item.data.evidence}</span>
              </div>
            </div>

            <div>
              <div className="text-zinc-500 uppercase text-[10px] tracking-wider mb-1">Vector CVSS 3.1</div>
              <code className="block p-2.5 rounded-lg bg-[#09090b] border border-white/[0.08] text-zinc-200 font-mono break-all">
                {item.data.cvss_vector}
              </code>
            </div>

            <div>
              <div className="text-zinc-500 uppercase text-[10px] tracking-wider mb-1">Justificación de Prioridad</div>
              <p className="text-zinc-300 leading-relaxed bg-[#16161a] border border-white/[0.07] rounded-lg p-3.5">
                {item.data.why_top}
              </p>
            </div>
          </div>
        )}

        {item.kind === "alert" && (
          <div className="space-y-4 text-xs">
            <div className="rounded-lg bg-red-500/[0.08] border border-red-500/25 p-3.5 flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <div className="text-zinc-100 font-medium leading-snug">{item.data.signature}</div>
            </div>

            <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3.5 space-y-2 font-mono">
              <div className="flex justify-between">
                <span className="text-zinc-500">Timestamp</span>
                <span className="text-zinc-200">{item.data.timestamp}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-zinc-500">Origen</span>
                <span className="text-zinc-200">{item.data.src_ip}:{item.data.src_port}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-zinc-500">Destino</span>
                <span className="text-zinc-200">{item.data.dest_ip}:{item.data.dest_port}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-zinc-500">Protocolo / Sev</span>
                <span className="text-zinc-200">{item.data.proto} · Prio {item.data.severity}</span>
              </div>
            </div>

            {(item.data.http_user_agent || item.data.http_url) && (
              <div className="rounded-lg bg-[#16161a] border border-white/[0.07] p-3.5 space-y-2">
                <div className="text-[10px] uppercase tracking-wider text-zinc-500">Contexto HTTP Capturado</div>
                <div>
                  <span className="text-zinc-500">Status / URL: </span>
                  <code className="text-zinc-200">{item.data.http_status || "—"} {item.data.http_url || "—"}</code>
                </div>
                <div>
                  <span className="text-zinc-500">User-Agent: </span>
                  <code className="text-cyan-300 break-all">{item.data.http_user_agent || "—"}</code>
                </div>
              </div>
            )}

            <div>
              <div className="text-[10px] uppercase tracking-wider text-zinc-500 mb-1">Evento JSON crudo (eve.json)</div>
              <pre className="p-3 rounded-lg bg-[#09090b] border border-white/[0.08] font-mono text-[11px] text-zinc-300 overflow-x-auto">
                {JSON.stringify(item.data, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
