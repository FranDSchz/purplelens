"""Suricata eve.json parser, live telemetry detector, and topology state engine."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from purplelens.paths import EVE_LIVE_PATH, EVE_SNAPSHOT_PATH, SURICATA_RULES_PATH


def is_suricata_running() -> bool:
    try:
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", "fc-suricata"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return res.returncode == 0 and res.stdout.strip().lower() == "true"
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def is_docker_lab_running() -> dict[str, bool]:
    """Check running state of the 3 core PurpleLens Docker containers."""
    status = {"objetivo": False, "atacante": False, "suricata": False}
    mapping = {
        "objetivo": "fc-objetivo",
        "atacante": "fc-atacante",
        "suricata": "fc-suricata",
    }
    for key, cname in mapping.items():
        try:
            res = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", cname],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            status[key] = res.returncode == 0 and res.stdout.strip().lower() == "true"
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            status[key] = False
    return status


def read_rules_text() -> str:
    if SURICATA_RULES_PATH.exists():
        return SURICATA_RULES_PATH.read_text(encoding="utf-8", errors="replace")
    return ""


def parse_eve_file(eve_path: Path, start_offset: int = 0, limit: int = 150) -> dict[str, Any]:
    """Parse Suricata EVE JSON lines file into structured alerts and SID counters."""
    alerts: list[dict[str, Any]] = []
    counts_by_sid: dict[str, int] = {}
    http_events = 0

    if not eve_path.exists():
        return {
            "alerts": [],
            "total_alerts": 0,
            "counts_by_sid": {},
            "http_events": 0,
            "file_size": 0,
            "topology_status": "idle",
        }

    size = eve_path.stat().st_size
    offset = start_offset if 0 <= start_offset <= size else 0

    with eve_path.open("rb") as fh:
        fh.seek(offset)
        raw = fh.read().decode("utf-8", errors="replace")

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        etype = ev.get("event_type")
        if etype == "http":
            http_events += 1
        elif etype == "alert":
            al = ev.get("alert", {})
            sid = str(al.get("signature_id", ""))
            counts_by_sid[sid] = counts_by_sid.get(sid, 0) + 1
            http_info = ev.get("http") or {}
            alerts.append({
                "id": f"{ev.get('timestamp', '')}-{sid}-{len(alerts)}",
                "timestamp": ev.get("timestamp", ""),
                "sid": sid,
                "signature": al.get("signature", ""),
                "category": al.get("category", ""),
                "severity": int(al.get("severity", 2)),
                "src_ip": ev.get("src_ip", ""),
                "src_port": ev.get("src_port", ""),
                "dest_ip": ev.get("dest_ip", ""),
                "dest_port": ev.get("dest_port", ""),
                "proto": ev.get("proto", ""),
                "http_user_agent": http_info.get("http_user_agent", ""),
                "http_url": http_info.get("url", ""),
                "http_status": http_info.get("status", ""),
                "metadata": al.get("metadata", {}),
            })

    alerts.reverse()

    # Determine visual topology state based on highest-signal SIDs triggered
    if counts_by_sid.get("1000001", 0) > 0:
        topo_status = "critical_backdoor"
    elif counts_by_sid.get("1000003", 0) > 0:
        topo_status = "evasion_caught"
    elif counts_by_sid.get("1000002", 0) > 0 or counts_by_sid.get("1000004", 0) > 0:
        topo_status = "recon_detected"
    elif len(alerts) > 0:
        topo_status = "alert"
    else:
        topo_status = "idle"

    return {
        "alerts": alerts[:limit],
        "total_alerts": len(alerts),
        "counts_by_sid": counts_by_sid,
        "http_events": http_events,
        "file_size": size,
        "topology_status": topo_status,
    }


def get_alerts_payload(mode: str = "auto", live_offset: int = 0) -> dict[str, Any]:
    live = is_suricata_running()
    if mode == "snapshot" or (mode == "auto" and not live):
        parsed = parse_eve_file(EVE_SNAPSHOT_PATH, 0)
        active_mode = "offline_snapshot"
    else:
        parsed = parse_eve_file(EVE_LIVE_PATH, live_offset)
        active_mode = "live"

    return {
        "mode": active_mode,
        "live_docker": live,
        **parsed,
    }
