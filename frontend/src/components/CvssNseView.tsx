import { useEffect, useState } from "react";
import { Calculator, Code2, Copy, Check, Terminal } from "lucide-react";
import type { BrandContext, FullStateResponse } from "../types";

interface CvssNseViewProps {
  state: FullStateResponse;
  brandContext: BrandContext;
}

interface CvssMetrics {
  AV: string;
  AC: string;
  PR: string;
  UI: string;
  S: string;
  C: string;
  I: string;
  A: string;
}

interface CvssCalcOutput {
  vector: string;
  base_score: number;
  severity: string;
  impact_score: number;
  exploitability_score: number;
  metrics: CvssMetrics;
}

const METRIC_DEFS: { key: keyof CvssMetrics; label: string; options: [string, string][] }[] = [
  { key: "AV", label: "Attack Vector (AV)", options: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
  { key: "AC", label: "Attack Complexity (AC)", options: [["L", "Low"], ["H", "High"]] },
  { key: "PR", label: "Privileges Required (PR)", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  { key: "UI", label: "User Interaction (UI)", options: [["N", "None"], ["R", "Required"]] },
  { key: "S", label: "Scope (S)", options: [["U", "Unchanged"], ["C", "Changed"]] },
  { key: "C", label: "Confidentiality (C)", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  { key: "I", label: "Integrity (I)", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  { key: "A", label: "Availability (A)", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
];

export function CvssNseView({ state, brandContext }: CvssNseViewProps) {
  const [metrics, setMetrics] = useState<CvssMetrics>({
    AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H",
  });
  const [result, setResult] = useState<CvssCalcOutput | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    fetch("/api/cvss/calculate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(metrics),
    })
      .then((r) => r.json())
      .then((d: CvssCalcOutput) => {
        if (active) setResult(d);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [metrics]);

  const applyPresetVector = (vector: string) => {
    const cleaned = vector.replace(/^CVSS:3\.1\//i, "");
    const next = { ...metrics };
    for (const part of cleaned.split("/")) {
      const [k, v] = part.split(":");
      if (k in next && v) {
        next[k as keyof CvssMetrics] = v;
      }
    }
    setMetrics(next);
  };

  const copyVector = () => {
    if (!result) return;
    navigator.clipboard?.writeText(result.vector);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const scoreTone =
    !result
      ? "text-zinc-300 border-white/10"
      : result.base_score >= 9.0
        ? "text-red-400 border-red-500/35 bg-red-500/[0.08]"
        : result.base_score >= 7.0
          ? "text-amber-300 border-amber-500/35 bg-amber-500/[0.08]"
          : result.base_score >= 4.0
            ? "text-sky-300 border-sky-500/35 bg-sky-500/[0.08]"
            : "text-emerald-400 border-emerald-500/35 bg-emerald-500/[0.08]";

  const nse = state.data.custom_nse;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-zinc-50">
          Calculadora FIRST CVSS v3.1 &amp; Script NSE Propio {brandContext === "academic" ? "(Puntos 2, 8 y 9)" : ""}
        </h1>
        <p className="text-xs text-zinc-400 mt-0.5">
          Scoring oficial para hallazgos sin CVE + ingeniería de scripts seguros en Lua para Nmap Scripting Engine
        </p>
      </div>

      {/* CVSS 3.1 Interactive Calculator */}
      <div className="rounded-xl bg-[#111114] border border-white/[0.08] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Calculator className="w-4 h-4 text-violet-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Calculadora Interactiva CVSS v3.1 (Spec FIRST)</h2>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {state.cvss_presets.map((p) => (
              <button
                key={p.id}
                onClick={() => applyPresetVector(p.vector)}
                title={p.description}
                className="px-2.5 py-1 rounded-md text-[11px] font-medium bg-white/[0.04] hover:bg-violet-500/20 text-zinc-300 hover:text-violet-200 border border-white/[0.08] transition-colors"
              >
                {p.label.split("·")[0].trim()}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Metric selectors */}
          <div className="xl:col-span-8 grid grid-cols-1 sm:grid-cols-2 gap-3">
            {METRIC_DEFS.map((m) => (
              <div key={m.key} className="rounded-lg bg-[#16161a] border border-white/[0.06] p-3">
                <div className="text-[11px] font-medium text-zinc-400 mb-2">{m.label}</div>
                <div className="flex flex-wrap gap-1.5">
                  {m.options.map(([val, lbl]) => {
                    const active = metrics[m.key] === val;
                    return (
                      <button
                        key={val}
                        onClick={() => setMetrics((prev) => ({ ...prev, [m.key]: val }))}
                        className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                          active
                            ? "bg-violet-600 text-white"
                            : "bg-[#0d0d10] text-zinc-400 hover:text-zinc-200 border border-white/[0.07]"
                        }`}
                      >
                        <span className="font-mono text-[10px] opacity-75 mr-1">{val}</span>
                        {lbl}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          {/* Live Score Card */}
          <div className="xl:col-span-4 rounded-xl bg-[#16161a] border border-white/[0.08] p-4 flex flex-col justify-between gap-4">
            <div className={`rounded-xl border p-4 text-center ${scoreTone}`}>
              <div className="text-[11px] uppercase tracking-wider opacity-80">CVSS v3.1 Base Score</div>
              <div className="text-5xl font-bold tabular-nums my-1">
                {result ? result.base_score.toFixed(1) : "—"}
              </div>
              <div className="text-sm font-semibold">{result?.severity ?? "..."}</div>
            </div>

            <div className="space-y-2.5 text-xs">
              <div>
                <div className="flex justify-between text-zinc-400 mb-1">
                  <span>Impact Sub-Score</span>
                  <span className="font-mono tabular-nums text-zinc-200">{result?.impact_score ?? 0} / 6.0</span>
                </div>
                <div className="h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                  <div
                    className="h-full bg-red-500 rounded-full transition-all"
                    style={{ width: `${Math.min(100, ((result?.impact_score ?? 0) / 6.0) * 100)}%` }}
                  />
                </div>
              </div>
              <div>
                <div className="flex justify-between text-zinc-400 mb-1">
                  <span>Exploitability Sub-Score</span>
                  <span className="font-mono tabular-nums text-zinc-200">{result?.exploitability_score ?? 0} / 3.9</span>
                </div>
                <div className="h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
                  <div
                    className="h-full bg-violet-500 rounded-full transition-all"
                    style={{ width: `${Math.min(100, ((result?.exploitability_score ?? 0) / 3.9) * 100)}%` }}
                  />
                </div>
              </div>
            </div>

            <div className="pt-2 border-t border-white/[0.07]">
              <div className="text-[10px] uppercase tracking-wider text-zinc-500 mb-1">Vector String</div>
              <div className="flex items-center justify-between gap-2 p-2 rounded-lg bg-[#09090b] border border-white/[0.08]">
                <code className="text-[10.5px] text-zinc-200 break-all leading-snug">{result?.vector ?? "..."}</code>
                <button
                  onClick={copyVector}
                  className="p-1 rounded text-zinc-400 hover:text-zinc-100 shrink-0"
                  title="Copiar vector"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Custom Lua NSE Script + Real Output */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 rounded-xl bg-[#111114] border border-white/[0.08] overflow-hidden">
          <div className="px-4 py-3 border-b border-white/[0.08] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Code2 className="w-4 h-4 text-violet-400" />
              <span className="text-sm font-semibold text-zinc-100 font-mono">{nse.filename}</span>
            </div>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
              categories: {nse.categories.join(", ")}
            </span>
          </div>
          <div className="p-3.5 bg-emerald-500/[0.04] border-b border-white/[0.06] text-xs text-zinc-300">
            <strong>Diseño <code>safe</code>:</strong> consulta de solo lectura (<code>id</code>), validación de <code>uid=0(root)</code> y cierre limpio con <code>exit</code> sin dejar procesos colgados ni modificar archivos.
          </div>
          <pre className="p-4 bg-[#0a0a0d] font-mono text-[11.5px] leading-relaxed text-zinc-300 overflow-auto max-h-[420px]">
            {nse.source}
          </pre>
        </div>

        <div className="xl:col-span-5 rounded-xl bg-[#111114] border border-white/[0.08] overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-white/[0.08] flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <span className="text-sm font-semibold text-zinc-100">Salida Real Verificada (Nmap 7.95)</span>
          </div>
          <pre className="p-4 bg-[#0a0a0d] font-mono text-[11.5px] leading-relaxed text-emerald-300/90 overflow-auto flex-1 max-h-[470px]">
            {nse.sample_output}
          </pre>
        </div>
      </div>
    </div>
  );
}
