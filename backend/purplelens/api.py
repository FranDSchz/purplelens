"""FastAPI application for PurpleLens (REST API + SSE streams + SPA static server)."""

from __future__ import annotations

import asyncio
import csv
import io
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from purplelens import __version__
from purplelens.cvss import CVSS_PRESETS, calculate_cvss31, parse_vector
from purplelens.enrichment import load_triage_dataset
from purplelens.mitre import build_mitre_matrix
from purplelens.paths import EVE_LIVE_PATH, FRONTEND_DIST_DIR
from purplelens.runner import ALLOWED_ACTIONS, list_actions, stream_action_sse
from purplelens.suricata import (
    get_alerts_payload,
    is_docker_lab_running,
    read_rules_text,
)

app = FastAPI(
    title="PurpleLens API",
    version=__version__,
    description="Purple Team Vulnerability Management, Risk-Based Triage (KEV/EPSS) & Suricata IDS Workbench",
)

# Runtime offset for clearing live alert view without altering files
_live_alert_offset: int = 0


class CvssCalculateRequest(BaseModel):
    vector: str | None = Field(default=None, description="Full CVSS v3.1 vector string")
    AV: str | None = None
    AC: str | None = None
    PR: str | None = None
    UI: str | None = None
    S: str | None = None
    C: str | None = None
    I: str | None = None
    A: str | None = None


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": __version__,
        "containers": is_docker_lab_running(),
    }


@app.get("/api/state")
def get_full_state() -> dict[str, Any]:
    """Consolidated state endpoint for fast SPA hydration."""
    data = load_triage_dataset()
    containers = is_docker_lab_running()
    alerts_now = get_alerts_payload(mode="auto", live_offset=_live_alert_offset)
    mitre = build_mitre_matrix(
        counts_by_sid=alerts_now.get("counts_by_sid", {}),
        hardening_checks=data.get("hardening", {}).get("checks", []),
    )
    return {
        "version": __version__,
        "containers": containers,
        "live_docker": containers["suricata"],
        "suricata_rules": read_rules_text(),
        "actions": list_actions(),
        "cvss_presets": CVSS_PRESETS,
        "mitre": mitre,
        "data": data,
    }


@app.get("/api/triage")
def get_triage() -> dict[str, Any]:
    data = load_triage_dataset()
    return {
        "funnel": data.get("funnel", {}),
        "risk_scores": data.get("risk_scores", {}),
        "enrichment_meta": data.get("enrichment_meta", {}),
        "service_cve_distribution": data.get("service_cve_distribution", {}),
        "confirmed_findings": data.get("confirmed_findings", []),
        "cves": data.get("cves", []),
        "phpcgi_check": data.get("phpcgi_check", {}),
    }


@app.get("/api/mitre")
def get_mitre(mode: str = Query(default="auto", pattern="^(auto|live|snapshot)$")) -> dict[str, Any]:
    data = load_triage_dataset()
    alerts_now = get_alerts_payload(mode=mode, live_offset=_live_alert_offset)
    return build_mitre_matrix(
        counts_by_sid=alerts_now.get("counts_by_sid", {}),
        hardening_checks=data.get("hardening", {}).get("checks", []),
    )


@app.get("/api/alerts")
def get_alerts(mode: str = Query(default="auto", pattern="^(auto|live|snapshot)$")) -> dict[str, Any]:
    return get_alerts_payload(mode=mode, live_offset=_live_alert_offset)


@app.get("/api/alerts/stream")
async def stream_alerts(mode: str = Query(default="auto", pattern="^(auto|live|snapshot)$")) -> StreamingResponse:
    async def event_gen():
        last_signature = ""
        for _ in range(1800):
            payload = get_alerts_payload(mode=mode, live_offset=_live_alert_offset)
            sig = f"{payload['mode']}:{payload['total_alerts']}:{payload['file_size']}"
            if sig != last_signature:
                last_signature = sig
                yield f"event: alerts\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
            await asyncio.sleep(1.2)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/alerts/clear")
def clear_alerts() -> dict[str, Any]:
    global _live_alert_offset
    if EVE_LIVE_PATH.exists():
        _live_alert_offset = EVE_LIVE_PATH.stat().st_size
    return {"ok": True, "offset": _live_alert_offset}


@app.post("/api/alerts/restore")
def restore_alerts() -> dict[str, Any]:
    global _live_alert_offset
    _live_alert_offset = 0
    return {"ok": True, "offset": 0}


@app.get("/api/actions")
def get_actions() -> dict[str, Any]:
    return {
        "containers": is_docker_lab_running(),
        "actions": list_actions(),
    }


@app.get("/api/actions/{action_id}/stream")
async def run_action_stream(action_id: str) -> StreamingResponse:
    """Execute strictly allowlisted Purple Team action and stream stdout via SSE."""
    if action_id not in ALLOWED_ACTIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Action '{action_id}' is not in the PurpleLens allowlist.",
        )
    return StreamingResponse(
        stream_action_sse(action_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/cvss/calculate")
def api_calculate_cvss(req: CvssCalculateRequest) -> dict[str, Any]:
    try:
        if req.vector:
            result = parse_vector(req.vector)
        else:
            if not all([req.AV, req.AC, req.PR, req.UI, req.S, req.C, req.I, req.A]):
                raise ValueError("Provide either 'vector' or all 8 CVSS v3.1 base metrics.")
            result = calculate_cvss31(
                av=req.AV or "",
                ac=req.AC or "",
                pr=req.PR or "",
                ui=req.UI or "",
                s=req.S or "",
                c=req.C or "",
                i=req.I or "",
                a=req.A or "",
            )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return result.to_dict()


@app.get("/api/export/json")
def export_json() -> JSONResponse:
    data = load_triage_dataset()
    return JSONResponse(
        content=data,
        headers={"Content-Disposition": 'attachment; filename="purplelens-audit-export.json"'},
    )


@app.get("/api/export/csv")
def export_csv() -> PlainTextResponse:
    data = load_triage_dataset()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["CVE", "Service", "Port", "CVSS", "In_CISA_KEV", "EPSS_Pct", "EPSS_Percentile"])
    for c in data.get("cves", []):
        writer.writerow([
            c.get("cve", ""),
            c.get("service", ""),
            c.get("port", ""),
            c.get("cvss", ""),
            "YES" if c.get("in_kev") else "NO",
            c.get("epss", ""),
            c.get("epss_percentile", ""),
        ])
    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="purplelens-triage-cves.csv"'},
    )


# Mount compiled React + Vite SPA assets if present
_assets_dir = FRONTEND_DIST_DIR / "assets"
if _assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found")

    if FRONTEND_DIST_DIR.exists():
        candidate = (FRONTEND_DIST_DIR / full_path).resolve()
        if full_path and str(candidate).startswith(str(FRONTEND_DIST_DIR.resolve())) and candidate.is_file():
            return FileResponse(candidate)
        index_html = FRONTEND_DIST_DIR / "index.html"
        if index_html.exists():
            return FileResponse(index_html)

    return JSONResponse(
        status_code=200,
        content={
            "message": "PurpleLens API running. Build frontend with 'cd frontend && npm run build' to serve the web UI.",
            "docs": "/docs",
        },
    )
