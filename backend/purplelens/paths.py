"""Centralized filesystem paths for PurpleLens."""

from __future__ import annotations

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
BACKEND_DIR = PACKAGE_DIR.parent
REPO_ROOT = BACKEND_DIR.parent

DATA_DIR = REPO_ROOT / "data"
EVID_PRE_DIR = DATA_DIR / "evidencias" / "pre"
EVID_POST_DIR = DATA_DIR / "evidencias" / "post"
TRIAGE_CACHE_PATH = DATA_DIR / "triage_cache.json"
EVE_SNAPSHOT_PATH = DATA_DIR / "eve_snapshot.json"

LAB_DIR = REPO_ROOT / "lab"
SURICATA_LOGS_DIR = LAB_DIR / "suricata" / "logs"
EVE_LIVE_PATH = SURICATA_LOGS_DIR / "eve.json"
SURICATA_RULES_PATH = LAB_DIR / "suricata" / "tp3.rules"
NSE_SCRIPT_PATH = LAB_DIR / "atacante" / "scripts" / "ingreslock-root-check.nse"
HARDEN_SCRIPT_PATH = LAB_DIR / "scripts" / "harden_objetivo.sh"

FRONTEND_DIST_DIR = REPO_ROOT / "frontend" / "dist"
