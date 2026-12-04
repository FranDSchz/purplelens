import { ArrowRight, CheckCircle2, Microscope, ShieldCheck } from "lucide-react";
import type { BrandContext, FullStateResponse } from "../types";

interface HardeningViewProps {
  state: FullStateResponse;
  brandContext: BrandContext;
}

export function HardeningView({ state, brandContext }: HardeningViewProps) {
  const { hardening } = state.data;
  const mitigatedCount = hardening.checks.filter((c) => c.mitigated).length;
  const reductionPct = Math.round(
    (hardening.ports_closed_delta / Math.max(1, hardening.open_ports_before)) * 100
  );
  const postSet = new Set(hardening.post_open_list.map((p) => p.port));

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-zinc-50">
            Remediación Verificable · Antes vs. Después {brandContext === "academic" ? "(Punto 15)" : ""}
          </h1>
          <p className="text-xs text-zinc-400 mt-0.5">
            Comparación automática parseada de <code>evidencias/pre/*.xml</code> vs. <code>evidencias/post/*.xml</code> tras ejecutar <code>harden_objetivo.sh</code>
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold px-3 py-1.5 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
          <ShieldCheck className="w-4 h-4" />
          {mitigatedCount}/{hardening.checks.length} controles verificados
        </span>
      </div>

      {/* Before -> After Hero Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5 items-stretch">
        <div className="rounded-xl bg-[#111114] border border-red-500/20 p-4 flex flex-col justify-between">
          <span className="text-[11px] font-mono uppercase text-red-400">Estado Inicial (Pre-Hardening)</span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-4xl font-bold tabular-nums text-zinc-50">{hardening.open_ports_before}</span>
            <span className="text-xs text-zinc-400">puertos TCP expuestos</span>
          </div>
          <span className="text-xs text-zinc-500 mt-1">Root shell 1524 · MySQL sin clave · FTP 230 · SSLv3</span>
        </div>

        <div className="rounded-xl bg-[#111114] border border-emerald-500/25 p-4 flex flex-col justify-between">
          <span className="text-[11px] font-mono uppercase text-emerald-400">Post-Hardening (Verificado)</span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-4xl font-bold tabular-nums text-zinc-50">{hardening.open_ports_after ?? "—"}</span>
            <span className="text-xs text-emerald-400 font-medium tabular-nums">
              -{hardening.ports_closed_delta} cerrados (-{reductionPct}%)
            </span>
          </div>
          <span className="text-xs text-zinc-500 mt-1">Todos los accesos sin contraseña y legacy cerrados</span>
        </div>

        {hardening.pam_forensic_note && (
          <div className="rounded-xl bg-violet-500/[0.06] border border-violet-500/25 p-4">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-violet-300 mb-1.5">
              <Microscope className="w-4 h-4 shrink-0" />
              Hallazgo real al re-verificar (PAM)
            </div>
            <p className="text-[11.5px] text-zinc-300 leading-relaxed">
              <code>anonymous_enable=NO</code> en <code>vsftpd.conf</code> no bastó: <code>/etc/pam.d/ftp</code> tenía <code>auth sufficient pam_ftp.so</code> y seguía devolviendo <code>230</code>. El re-escaneo detectó el bypass y permitió cerrarlo en PAM + <code>/etc/ftpusers</code>.
            </p>
          </div>
        )}
      </div>

      {/* Controls Verification Matrix — Clean non-overflowing card rows */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] overflow-hidden">
        <div className="px-4 py-3 border-b border-white/[0.08] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zinc-100">Matriz de Controles Aplicados y Re-verificados</h2>
          <span className="text-xs text-zinc-500">Evidencia XML independiente con Nmap 7.95</span>
        </div>
        <div className="divide-y divide-white/[0.06]">
          {hardening.checks.map((chk) => (
            <div key={chk.id} className="p-4 hover:bg-white/[0.02] transition-colors">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-center">
                <div className="lg:col-span-3">
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-white/[0.06] text-zinc-300">
                      {chk.tier}
                    </span>
                    <span className="font-mono text-xs font-semibold text-violet-300">{chk.port}</span>
                  </div>
                  <div className="text-xs font-medium text-zinc-200 mt-1">{chk.service}</div>
                </div>

                <div className="lg:col-span-4">
                  <div className="text-xs text-zinc-200">{chk.control}</div>
                  <div className="font-mono text-[10.5px] text-zinc-500 mt-1 truncate" title={chk.verification_cmd}>
                    $ {chk.verification_cmd}
                  </div>
                </div>

                <div className="lg:col-span-5 flex flex-wrap sm:flex-nowrap items-center gap-2 text-xs">
                  <div className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-red-500/[0.08] border border-red-500/20 text-red-300">
                    <div className="text-[10px] uppercase tracking-wider text-red-400/70">Antes</div>
                    <div className="leading-snug">{chk.before_status}</div>
                  </div>
                  <ArrowRight className="w-3.5 h-3.5 text-zinc-600 shrink-0 hidden sm:block" />
                  <div className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-emerald-500/[0.08] border border-emerald-500/25 text-emerald-300">
                    <div className="text-[10px] uppercase tracking-wider text-emerald-400/70 flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" />
                      Después
                    </div>
                    <div className="leading-snug font-medium">{chk.after_status}</div>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Port Surface Diff Grid */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="text-sm font-semibold text-zinc-100">Mapa de Superficie TCP (Cerrados vs. Riesgo Residual EoL)</h3>
          <div className="flex items-center gap-3 text-[11px] text-zinc-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              Cerrado ({hardening.ports_closed_delta})
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-zinc-500" />
              Residual abierto ({hardening.open_ports_after ?? 0})
            </span>
          </div>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-7 gap-2">
          {hardening.pre_open_list.map((p) => {
            const isClosed = hardening.has_post_data && !postSet.has(p.port);
            return (
              <div
                key={p.port}
                className={`rounded-lg px-2.5 py-2 border font-mono text-xs transition-colors ${
                  isClosed
                    ? "bg-emerald-500/[0.08] border-emerald-500/25 text-emerald-300"
                    : "bg-[#16161a] border-white/[0.07] text-zinc-400"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className={`font-semibold tabular-nums ${isClosed ? "line-through opacity-80" : "text-zinc-200"}`}>
                    {p.port}
                  </span>
                  <span className={`w-1.5 h-1.5 rounded-full ${isClosed ? "bg-emerald-400" : "bg-zinc-600"}`} />
                </div>
                <div className="text-[10.5px] truncate mt-0.5">{p.service}</div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
