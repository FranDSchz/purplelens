// Official FIRST CVSS v3.1 Base Score calculation (client-side mirror of backend/purplelens/cvss.py)
// Ensures 0ms offline / GitHub Pages static demo support with identical FIRST Appendix A math.

export interface CvssMetricsInput {
  AV: string;
  AC: string;
  PR: string;
  UI: string;
  S: string;
  C: string;
  I: string;
  A: string;
}

export interface CvssCalculation {
  vector: string;
  base_score: number;
  severity: string;
  impact_score: number;
  exploitability_score: number;
  metrics: CvssMetricsInput;
}

const AV_W: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_W: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_W: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA_W: Record<string, number> = { N: 0.0, L: 0.22, H: 0.56 };

function roundup(val: number): number {
  const intInput = Math.round(val * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

function rating(score: number): string {
  if (score <= 0) return "None";
  if (score <= 3.9) return "Low";
  if (score <= 6.9) return "Medium";
  if (score <= 8.9) return "High";
  return "Critical";
}

export function calculateCvss31Local(m: CvssMetricsInput): CvssCalculation {
  const av = AV_W[m.AV] ?? 0.85;
  const ac = AC_W[m.AC] ?? 0.77;
  const pr = (m.S === "C" ? PR_C[m.PR] : PR_U[m.PR]) ?? 0.85;
  const ui = UI_W[m.UI] ?? 0.85;
  const c = CIA_W[m.C] ?? 0;
  const i = CIA_W[m.I] ?? 0;
  const a = CIA_W[m.A] ?? 0;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    m.S === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore = 0;
  if (impact > 0) {
    baseScore =
      m.S === "U"
        ? roundup(Math.min(impact + exploitability, 10))
        : roundup(Math.min(1.08 * (impact + exploitability), 10));
  }

  return {
    vector: `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`,
    base_score: baseScore,
    severity: rating(baseScore),
    impact_score: Math.round(Math.max(0, impact) * 100) / 100,
    exploitability_score: Math.round(exploitability * 100) / 100,
    metrics: m,
  };
}
