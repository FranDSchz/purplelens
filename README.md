# PurpleLens

[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-8b5cf6?style=flat&logo=githubpages&logoColor=white)](https://frandschz.github.io/purplelens/)
[![CI](https://github.com/FranDSchz/purplelens/actions/workflows/ci.yml/badge.svg)](https://github.com/FranDSchz/purplelens/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![React 19 + TypeScript](https://img.shields.io/badge/React_19-TypeScript-61dafb?logo=react&logoColor=09090b)
![Suricata 7](https://img.shields.io/badge/Suricata_IDS-7.0.7-ef4444)
![License: MIT](https://img.shields.io/badge/License-MIT-8b5cf6)

> **Live Portfolio Demo (0s cold start):** https://frandschz.github.io/purplelens/

**PurpleLens** is a full-stack **Purple Team Vulnerability Management, Risk-Based Triage (KEV/EPSS), and Out-of-Band Suricata IDS Workbench**.

Built over an isolated Docker Compose range (`10.10.10.0/24`), PurpleLens closes the entire vulnerability lifecycle inside a single web interface—from controlled active scanning and custom Lua NSE scripting, through CISA KEV + FIRST EPSS risk prioritization and MITRE ATT&CK coverage mapping, to live Suricata evasion testing, verifiable system hardening (*Before vs. After*), and printable PDF audit reporting.

---

## Key Capabilities

- **Risk-Based Vulnerability Triage (CVSS × EPSS × CISA KEV):** Parses real Nmap XML (`-oX`) outputs (including vendor-prefixed CVE entries), enriches all detected CVEs against the official **CISA KEV** catalog and **FIRST EPSS** API with offline caching, and plots every finding on an interactive **CVSS vs. EPSS Scatter Plot** alongside actively confirmed non-CVE exposures.
- **Interactive Purple Team Workbench (Live SSE + Animated Topology):** Streams real-time stdout from strictly allowlisted Docker lab scenarios via Server-Sent Events (`shell=False`, zero arbitrary command input) while updating a live SVG network topology and Suricata 7.0.7 alert feed. Includes an automatic **Offline Replay Snapshot** mode when Docker is stopped.
- **Out-of-Band Suricata IDS & Evasion Testing:** Deploys Suricata attached passively to the target container's `eth0` namespace (`network_mode: "service:objetivo"`), demonstrating host-log blindspots (0 entries in `last`/`wtmp`), User-Agent signature bypass, and behavioral counter-detection (HTTP `404` burst and TCP SYN sweep thresholds).
- **Custom Safe Lua NSE Script (`ingreslock-root-check.nse`):** Read-only Nmap Scripting Engine module (`categories = {"vuln", "safe", "auth"}`) that verifies unauthenticated root bindshell exposure, exits cleanly without leaving orphan processes, and reports formal `CWE-306` / `CVSSv3 9.8` output via Nmap's `vulns` library.
- **MITRE ATT&CK Coverage Matrix:** Maps lab techniques (`T1595.002`, `T1046`, `T1078`, `T1059.004`, `T1036`, `T1070`) across three defense layers: *Host Logs*, *Suricata IDS*, and *Hardening Controls*.
- **Verifiable Hardening Diff (Before vs. After):** Applies automated containment and hardening on Metasploitable 2 (including fixing a real PAM bypass in `/etc/pam.d/ftp` via `pam_ftp.so` caught during re-verification) and computes deterministic Exposure Risk Scores (`100 → 28`, `-72%` risk reduction; `21 → 12` TCP ports, `7/7` controls verified).
- **Official FIRST CVSS v3.1 Calculator & PDF Audit Export:** Implements the exact FIRST v3.1 Base Score specification (including Scope Changed and Appendix A `roundup`) with interactive *what-if* presets, CSV/JSON exports, and a light-theme printable PDF audit report.

---

## Architecture

```mermaid
flowchart TB
    subgraph SPA["Frontend · React 19 + TypeScript + Tailwind CSS"]
        UI["Overview · Workbench (SSE) · Scatter CVSS×EPSS · MITRE ATT&CK · Hardening Diff · CVSS 3.1 & NSE · Executive PDF"]
    end

    subgraph API["Backend · FastAPI (127.0.0.1:8080)"]
        REST["api.py (REST + SSE + OpenAPI /docs + Static SPA)"]
        SEC["runner.py (Closed Allowlist · shell=False)"]
        CORE["nmap_parser.py · enrichment.py · cvss.py · mitre.py · suricata.py"]
    end

    subgraph LAB["Isolated Docker Range (10.10.10.0/24 · No Target Egress)"]
        ATK["fc-atacante (10.10.10.10)\nAlpine + Nmap/NSE + Custom Lua"]
        OBJ["fc-objetivo (10.10.10.20)\nMetasploitable 2"]
        IDS["fc-suricata (eth0 TAP)\nSuricata 7.0.7 + tp3.rules"]
        ATK -->|"Nmap / NSE / Evasion"| OBJ
        IDS -. "Passive out-of-band capture" .-> OBJ
    end

    SPA <-->|"REST + EventSource (SSE)"| REST
    REST --> SEC & CORE
    SEC -->|"docker compose exec (allowlisted)"| LAB
    IDS -->|"eve.json"| CORE
```

---

## Quick Start

### 1. Backend & Test Suite (Python 3.11+)
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r backend\requirements.txt
.\.venv\Scripts\pytest -v
```

### 2. Frontend Production Build (Node 20+)
```powershell
cd frontend
npm ci
npm run build
cd ..
```

### 3. Launch Web Workbench (Works Live with Docker or 100% Offline via Curated Snapshots)
```powershell
# Optional: start the isolated Docker lab (requires Docker Desktop running)
docker compose up -d --build

# Start PurpleLens server (serves API + OpenAPI /docs + compiled SPA on http://127.0.0.1:8080)
powershell -ExecutionPolicy Bypass -File .\lab\scripts\start_purplelens.ps1
```

To reset the target container back to its initial unhardened state and clear live Suricata logs:
```powershell
powershell -ExecutionPolicy Bypass -File .\lab\scripts\reset_demo.ps1
```

---

## Security & AppSec Design Notes

- **Zero Command Injection Surface:** `backend/purplelens/runner.py` maps client requests strictly against a closed dictionary of predefined action IDs (`ALLOWED_ACTIONS`) using `asyncio.create_subprocess_exec` with `shell=False`. Unknown IDs and traversal payloads are rejected with HTTP `400`/`404` and covered by automated tests in `tests/test_api.py`.
- **Localhost-Only Control Plane:** The server binds to `127.0.0.1:8080` by default.
- **Network Isolation:** Target containers run on an `internal: true` Docker bridge (`10.10.10.0/24`) with zero Internet egress.

---

## Repository Layout

```text
purplelens/
├── .github/workflows/ci.yml      # GitHub Actions CI (pytest + tsc/Vite build)
├── docker-compose.yml            # Isolated 10.10.10.0/24 Docker range
├── backend/purplelens/           # Modular FastAPI backend (api, cvss, mitre, nmap_parser, enrichment, suricata, runner)
├── frontend/                     # React 19 + TypeScript + Vite + Tailwind CSS v4 SPA
├── lab/                          # Attacker image + custom Lua NSE, Suricata 7 config/rules, hardening & reset scripts
├── data/                         # Verified Nmap XMLs (pre/post), KEV/EPSS offline cache, Suricata EVE snapshot
├── tests/                        # 17 unit, integration & security pytest checks
└── docs/                         # Defense playbook and presentation notes
```

---

## Legal & Ethical Disclaimer

This project is intended exclusively for authorized cybersecurity education, defensive engineering, and research inside isolated local laboratory environments (`10.10.10.0/24`). Never execute active scans or verification scripts against external systems without explicit written authorization (in Argentina, unauthorized access is prosecuted under Law 26.388, Art. 153 bis of the Penal Code).
