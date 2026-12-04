import {
  Activity,
  Briefcase,
  Calculator,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  FileText,
  GraduationCap,
  Grid3x3,
  LayoutDashboard,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { AppView, BrandContext } from "../types";

interface SidebarProps {
  activeView: AppView;
  onSelectView: (v: AppView) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  brandContext: BrandContext;
  onToggleBrand: () => void;
  alertCount: number;
  containers: { objetivo: boolean; atacante: boolean; suricata: boolean };
}

interface NavGroup {
  label: string;
  items: { id: AppView; label: string; academicTag?: string; icon: typeof LayoutDashboard; badge?: number }[];
}

export function Sidebar({
  activeView,
  onSelectView,
  collapsed,
  onToggleCollapse,
  brandContext,
  onToggleBrand,
  alertCount,
  containers,
}: SidebarProps) {
  const groups: NavGroup[] = [
    {
      label: "Operations",
      items: [
        { id: "overview", label: "Overview", academicTag: "Resumen", icon: LayoutDashboard },
        { id: "workbench", label: "Purple Workbench", academicTag: "P10–P12 Live", icon: Terminal, badge: alertCount },
      ],
    },
    {
      label: "Analysis",
      items: [
        { id: "triage", label: "Risk Triage", academicTag: "P3–P6 · KEV/EPSS", icon: Crosshair },
        { id: "mitre", label: "MITRE ATT&CK", academicTag: "Cobertura", icon: Grid3x3 },
      ],
    },
    {
      label: "Remediation & Tools",
      items: [
        { id: "hardening", label: "Hardening Diff", academicTag: "P15 Antes/Después", icon: ShieldCheck },
        { id: "cvss-nse", label: "CVSS 3.1 & NSE", academicTag: "P2 · P8 · P9", icon: Calculator },
      ],
    },
    {
      label: "Reporting",
      items: [
        { id: "executive", label: "Executive Brief", academicTag: "P16 Gerencia", icon: FileText },
      ],
    },
  ];

  const allUp = containers.objetivo && containers.atacante && containers.suricata;

  return (
    <aside
      className={`no-print h-screen sticky top-0 flex flex-col border-r border-white/[0.08] bg-[#0b0b0e] transition-all duration-200 shrink-0 ${
        collapsed ? "w-[68px]" : "w-[244px]"
      }`}
    >
      {/* Brand header */}
      <div className="h-14 px-3.5 flex items-center justify-between border-b border-white/[0.08]">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-violet-500 to-indigo-600 flex items-center justify-center shrink-0 shadow-sm shadow-violet-500/20">
            <svg viewBox="0 0 24 24" className="w-4 h-4 text-white" fill="none" stroke="currentColor" strokeWidth="2.2">
              <polygon points="12 2 22 19 2 19" />
              <circle cx="12" cy="14" r="2.2" fill="currentColor" />
            </svg>
          </div>
          {!collapsed && (
            <div className="truncate">
              <div className="text-sm font-semibold tracking-tight text-zinc-100 leading-tight">PurpleLens</div>
              <div className="text-[11px] text-zinc-500 truncate">
                {brandContext === "academic" ? "UTN FRRe · TP3 Grupo 5" : "Purple Team Workbench"}
              </div>
            </div>
          )}
        </div>
        <button
          onClick={onToggleCollapse}
          className="p-1 rounded-md text-zinc-500 hover:text-zinc-200 hover:bg-white/[0.05] transition-colors"
          title={collapsed ? "Expandir barra" : "Colapsar barra"}
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      {/* Navigation groups */}
      <nav className="flex-1 overflow-y-auto py-3 px-2.5 space-y-5">
        {groups.map((group) => (
          <div key={group.label}>
            {!collapsed && (
              <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                {group.label}
              </div>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => onSelectView(item.id)}
                    title={collapsed ? item.label : undefined}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-[13px] font-medium transition-all ${
                      active
                        ? "bg-white/[0.08] text-zinc-50 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
                        : "text-zinc-400 hover:text-zinc-100 hover:bg-white/[0.04]"
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className={`w-4 h-4 shrink-0 ${active ? "text-violet-400" : "text-zinc-500"}`} />
                      {!collapsed && (
                        <span className="truncate text-left">
                          <span className="block leading-tight">{item.label}</span>
                          {brandContext === "academic" && item.academicTag && (
                            <span className="block text-[10px] text-zinc-500 font-normal">{item.academicTag}</span>
                          )}
                        </span>
                      )}
                    </span>
                    {!collapsed && typeof item.badge === "number" && item.badge > 0 && (
                      <span className="tabular-nums text-[10px] font-semibold px-1.5 py-0.5 rounded-md bg-rose-500/15 text-rose-300 border border-rose-500/25">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Bottom status & context switch */}
      <div className="p-2.5 border-t border-white/[0.08] space-y-2">
        {!collapsed && (
          <div className="px-2.5 py-2 rounded-lg bg-white/[0.02] border border-white/[0.06]">
            <div className="flex items-center justify-between text-[11px] mb-1.5">
              <span className="text-zinc-500 flex items-center gap-1.5">
                <Activity className="w-3 h-3" />
                Docker Lab
              </span>
              <span className={`font-medium ${allUp ? "text-emerald-400" : "text-amber-400"}`}>
                {allUp ? "3/3 Online" : "Offline Replay"}
              </span>
            </div>
            <div className="grid grid-cols-3 gap-1 text-[10px] font-mono">
              {(["objetivo", "atacante", "suricata"] as const).map((k) => (
                <div
                  key={k}
                  className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/40 text-zinc-400 truncate"
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                      containers[k] ? "bg-emerald-400" : "bg-zinc-600"
                    }`}
                  />
                  <span className="truncate">{k.slice(0, 4)}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        <button
          onClick={onToggleBrand}
          title="Alternar entre vista limpia de Portfolio y etiquetas de Defensa UTN TP3"
          className="w-full flex items-center justify-center gap-2 px-2.5 py-1.5 rounded-lg text-[11px] font-medium border border-white/[0.08] bg-white/[0.03] hover:bg-white/[0.07] text-zinc-300 transition-colors"
        >
          {brandContext === "academic" ? (
            <>
              <GraduationCap className="w-3.5 h-3.5 text-violet-400 shrink-0" />
              {!collapsed && <span>Modo Defensa UTN</span>}
            </>
          ) : (
            <>
              <Briefcase className="w-3.5 h-3.5 text-sky-400 shrink-0" />
              {!collapsed && <span>Modo Portfolio CV</span>}
            </>
          )}
        </button>
      </div>
    </aside>
  );
}
