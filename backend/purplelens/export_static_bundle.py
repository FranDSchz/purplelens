"""Generate static demo JSON bundle for GitHub Pages / offline CDN deployments.

Exports the exact curated state, alerts snapshot, and verified lab action
outputs into frontend/public/static-demo/bundle.json so PurpleLens runs
100% interactively without requiring a backend server or Docker daemon.
"""

from __future__ import annotations

import json
from pathlib import Path

from purplelens import __version__
from purplelens.cvss import CVSS_PRESETS
from purplelens.enrichment import load_triage_dataset
from purplelens.mitre import build_mitre_matrix
from purplelens.paths import EVE_SNAPSHOT_PATH, REPO_ROOT
from purplelens.runner import ALLOWED_ACTIONS, list_actions
from purplelens.suricata import parse_eve_file, read_rules_text

STATIC_BUNDLE_PATH = REPO_ROOT / "frontend" / "public" / "static-demo" / "bundle.json"


def export_static_bundle(out_path: Path = STATIC_BUNDLE_PATH) -> Path:
    data = load_triage_dataset()
    alerts_snapshot = parse_eve_file(EVE_SNAPSHOT_PATH, 0)
    mitre = build_mitre_matrix(
        counts_by_sid=alerts_snapshot.get("counts_by_sid", {}),
        hardening_checks=data.get("hardening", {}).get("checks", []),
    )

    state_payload = {
        "version": __version__,
        "containers": {"objetivo": False, "atacante": False, "suricata": False},
        "live_docker": False,
        "suricata_rules": read_rules_text(),
        "actions": list_actions(),
        "cvss_presets": CVSS_PRESETS,
        "mitre": mitre,
        "data": data,
    }

    alerts_payload = {
        "mode": "offline_snapshot",
        "live_docker": False,
        **alerts_snapshot,
    }

    action_replays = {
        aid: {
            "id": act.id,
            "title": act.title,
            "command": " ".join(act.command),
            "expected_sids": list(act.expected_sids),
            "lines": list(act.simulated_lines),
        }
        for aid, act in ALLOWED_ACTIONS.items()
    }

    bundle = {
        "static_demo": True,
        "state": state_payload,
        "alerts": alerts_payload,
        "action_replays": action_replays,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return out_path


if __name__ == "__main__":
    dest = export_static_bundle()
    size_kb = dest.stat().st_size / 1024
    print(f"[OK] Static demo bundle written to {dest} ({size_kb:.1f} KB)")
