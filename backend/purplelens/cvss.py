"""Official FIRST CVSS v3.1 Base Score calculator and vector parser."""

from __future__ import annotations

import math
from dataclasses import dataclass

AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_WEIGHTS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"N": 0.00, "L": 0.22, "H": 0.56}
SCOPE_VALUES = {"U", "C"}


def _roundup(value: float) -> float:
    """Official FIRST CVSS v3.1 Appendix A roundup implementation."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_rating(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


@dataclass(frozen=True)
class CvssResult:
    vector: str
    base_score: float
    severity: str
    impact_score: float
    exploitability_score: float
    metrics: dict[str, str]

    def to_dict(self) -> dict[str, object]:
        return {
            "vector": self.vector,
            "base_score": self.base_score,
            "severity": self.severity,
            "impact_score": self.impact_score,
            "exploitability_score": self.exploitability_score,
            "metrics": self.metrics,
        }


def calculate_cvss31(
    av: str,
    ac: str,
    pr: str,
    ui: str,
    s: str,
    c: str,
    i: str,
    a: str,
) -> CvssResult:
    """Calculate exact CVSS v3.1 Base Score from metric values."""
    av, ac, pr, ui, s, c, i, a = (
        av.upper(),
        ac.upper(),
        pr.upper(),
        ui.upper(),
        s.upper(),
        c.upper(),
        i.upper(),
        a.upper(),
    )

    if av not in AV_WEIGHTS:
        raise ValueError(f"Invalid AV metric: {av}")
    if ac not in AC_WEIGHTS:
        raise ValueError(f"Invalid AC metric: {ac}")
    if s not in SCOPE_VALUES:
        raise ValueError(f"Invalid S metric: {s}")
    pr_map = PR_WEIGHTS_CHANGED if s == "C" else PR_WEIGHTS_UNCHANGED
    if pr not in pr_map:
        raise ValueError(f"Invalid PR metric: {pr}")
    if ui not in UI_WEIGHTS:
        raise ValueError(f"Invalid UI metric: {ui}")
    for name, val in (("C", c), ("I", i), ("A", a)):
        if val not in CIA_WEIGHTS:
            raise ValueError(f"Invalid {name} metric: {val}")

    iss = 1.0 - ((1.0 - CIA_WEIGHTS[c]) * (1.0 - CIA_WEIGHTS[i]) * (1.0 - CIA_WEIGHTS[a]))

    if s == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * AV_WEIGHTS[av] * AC_WEIGHTS[ac] * pr_map[pr] * UI_WEIGHTS[ui]

    if impact <= 0:
        base_score = 0.0
    elif s == "U":
        base_score = _roundup(min(impact + exploitability, 10.0))
    else:
        base_score = _roundup(min(1.08 * (impact + exploitability), 10.0))

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
    return CvssResult(
        vector=vector,
        base_score=base_score,
        severity=severity_rating(base_score),
        impact_score=round(max(impact, 0.0), 2),
        exploitability_score=round(exploitability, 2),
        metrics={"AV": av, "AC": ac, "PR": pr, "UI": ui, "S": s, "C": c, "I": i, "A": a},
    )


def parse_vector(vector: str) -> CvssResult:
    """Parse a CVSS v3.1 vector string (with or without 'CVSS:3.1/' prefix)."""
    cleaned = vector.strip()
    if cleaned.upper().startswith("CVSS:3.1/"):
        cleaned = cleaned[len("CVSS:3.1/") :]

    parts: dict[str, str] = {}
    for token in cleaned.split("/"):
        if ":" not in token:
            raise ValueError(f"Malformed CVSS token: {token}")
        k, v = token.split(":", 1)
        parts[k.upper()] = v.upper()

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in required if k not in parts]
    if missing:
        raise ValueError(f"Missing CVSS v3.1 metrics: {', '.join(missing)}")

    return calculate_cvss31(
        av=parts["AV"],
        ac=parts["AC"],
        pr=parts["PR"],
        ui=parts["UI"],
        s=parts["S"],
        c=parts["C"],
        i=parts["I"],
        a=parts["A"],
    )


CVSS_PRESETS = [
    {
        "id": "bindshell_1524",
        "label": "Puerto 1524 · Root Bindshell (CWE-306)",
        "description": "Shell root directa por red sin autenticación ni interacción.",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    {
        "id": "mysql_root",
        "label": "MySQL 3306 · Root sin contraseña (CWE-287)",
        "description": "Acceso administrativo total a la base de datos por red.",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    {
        "id": "ftp_anon_read",
        "label": "FTP 21 · Anónimo solo lectura (CWE-287)",
        "description": "Directorio listado sin credenciales (confidencialidad baja).",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    {
        "id": "ftp_anon_write_whatif",
        "label": "Escenario What-If · FTP Anónimo + Escritura + Escape",
        "description": "Qué pasa si además permite subir archivos y afectar otros servicios (S:C).",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N",
    },
]
