"""Strictly allowlisted Purple Team lab action runner with SSE streaming.

Security design:
- Commands are mapped strictly by predefined action_id (closed allowlist).
- Zero user-supplied command strings or shell interpolation (shell=False).
- Includes an automatic clearly labeled [OFFLINE REPLAY] fallback when Docker
  is unavailable, ensuring reliable demonstrations in offline/portfolio mode.
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from typing import Any, AsyncIterator

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

from purplelens.enrichment import rebuild_triage_cache
from purplelens.paths import REPO_ROOT
from purplelens.suricata import is_docker_lab_running


@dataclass(frozen=True)
class LabAction:
    id: str
    title: str
    short_label: str
    phase: str
    academic_ref: str
    description: str
    expected_sids: tuple[str, ...]
    command: tuple[str, ...]
    simulated_lines: tuple[str, ...]
    refresh_cache_after: bool = False


ALLOWED_ACTIONS: dict[str, LabAction] = {
    "act1_blindspot": LabAction(
        id="act1_blindspot",
        title="Acto 1 · Punto Ciego 1524 vs. Suricata Out-of-Band",
        short_label="Acto 1 · Punto Ciego",
        phase="Detection",
        academic_ref="Puntos 11 y 12-a",
        description="Conecta al bindshell 1524 (solo lectura), comprueba 0 registros en last/wtmp y dispara sid:1000001 en Suricata.",
        expected_sids=("1000001", "1000005"),
        command=("docker", "compose", "exec", "-T", "atacante", "demo.sh", "act1-blindspot"),
        simulated_lines=(
            "[SIMULATED REPLAY · Docker offline] Conectando a 10.10.10.20:1524 (solo lectura)...",
            "uid=0(root) gid=0(root) groups=0(root)",
            "hostname: metasploitable",
            "--- last -n 5 (wtmp) ---",
            "root     pts/0  :0.0  still logged in  (0 registros de 10.10.10.10)",
            "--- Contraste FTP anónimo (21/tcp) ---",
            "220 (vsFTPd 2.3.4) -> 230 Login successful -> vsftpd.log SI registra OK LOGIN",
            "[SURICATA IDS] [1:1000001:2] TP3 [P12-a] Conexion entrante al backdoor ingreslock (1524)",
            "[SURICATA IDS] [1:1000005:1] TP3 [Compensatorio P15] Intento de login FTP anonimo detectado",
        ),
    ),
    "act2_nse": LabAction(
        id="act2_nse",
        title="Acto 2 · Script NSE Propio (ingreslock-root-check.nse)",
        short_label="Acto 2 · NSE Propio",
        phase="Verification",
        academic_ref="Puntos 2, 8 y 9",
        description="Ejecuta el script Lua seguro (vuln, safe, auth) que formaliza el puerto 1524 como CWE-306 / CVSS 9.8.",
        expected_sids=("1000001",),
        command=("docker", "compose", "exec", "-T", "atacante", "demo.sh", "act2-nse"),
        simulated_lines=(
            "[SIMULATED REPLAY · Docker offline] nmap -Pn -p 1524 --script ingreslock-root-check 10.10.10.20",
            "PORT     STATE SERVICE",
            "1524/tcp open  ingreslock",
            "| ingreslock-root-check:",
            "|   VULNERABLE:",
            "|   Bindshell de root sin autenticacion en puerto 1524 (ingreslock)",
            "|     State: VULNERABLE",
            "|     IDs:  CWE:CWE-306",
            "|     Risk factor: High  CVSSv3: 9.8 (Critica - AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
            "|     Exploit results: Verificacion solo lectura (id): uid=0(root) gid=0(root) groups=0(root)",
            "Nmap done: 1 IP address (1 host up) scanned in 0.35 seconds",
        ),
    ),
    "act3_evasion": LabAction(
        id="act3_evasion",
        title="Acto 3 · Firma UA → Bypass Chrome → Detección Comportamental",
        short_label="Acto 3 · Evasión IDS",
        phase="Evasion",
        academic_ref="Punto 12 (Evasión)",
        description="Dispara sid:1000002 con UA por defecto, luego cambia http.useragent a Chrome (bypass) y dispara sid:1000003 comportamental.",
        expected_sids=("1000002", "1000003"),
        command=("docker", "compose", "exec", "-T", "atacante", "demo.sh", "act3-evasion"),
        simulated_lines=(
            "[SIMULATED REPLAY · Docker offline] [Paso 3A] nmap -Pn -p 80 --script http-title 10.10.10.20",
            "-> [SURICATA IDS] [1:1000002:1] Firma detectada: User-Agent de Nmap Scripting Engine",
            "[Paso 3B] EVASION: --script-args http.useragent='Mozilla/5.0 ... Chrome/126.0.0.0' + sondeo de rutas",
            "-> sid:1000002 NO dispara (firma evadida exitosamente)",
            "-> [SURICATA IDS] [1:1000003:1] Comportamental: Rafaga anomala de HTTP 404 (enumeracion web evadiendo firma UA)",
        ),
    ),
    "act4_harden": LabAction(
        id="act4_harden",
        title="Acto 4 · Aplicar Hardening Real en fc-objetivo",
        short_label="Acto 4 · Hardening",
        phase="Remediation",
        academic_ref="Punto 15",
        description="Cierra 1524 y legacy en inetd, bloquea FTP anónimo en vsftpd+PAM, restringe MySQL/PostgreSQL a localhost y refuerza Apache/Postfix.",
        expected_sids=(),
        command=("docker", "compose", "exec", "-T", "objetivo", "bash", "/usr/local/bin/harden_objetivo.sh"),
        simulated_lines=(
            "[SIMULATED REPLAY · Docker offline] Aplicando remediación Punto 15 en metasploitable...",
            "[OK] Inmediata: ingreslock (1524) y legacy (telnet/rsh/rlogin/rexec) comentados en /etc/inetd.conf",
            "[OK] Inmediata: FTP anonimo bloqueado en vsftpd.conf + /etc/pam.d/ftp (pam_ftp.so) + /etc/ftpusers",
            "[OK] Corto plazo: MySQL root con contrasena fuerte y bind-address = 127.0.0.1",
            "[OK] Corto plazo: Apache TraceEnable Off + Postfix sin SSLv3 ni cifrados aNULL/EXPORT/DH debil",
            "[OK] Mediano plazo: PostgreSQL 8.3 restringido a localhost + ProFTPD/UnrealIRCd detenidos",
        ),
    ),
    "act5_verify_post": LabAction(
        id="act5_verify_post",
        title="Acto 5 · Re-escaneo de Verificación Post-Hardening",
        short_label="Acto 5 · Re-verificar",
        phase="Verification",
        academic_ref="Punto 15 (Verificación)",
        description="Re-escanea Metasploitable 2 tras el hardening, guarda evidencias/post/*.xml y actualiza la matriz Antes/Después.",
        expected_sids=("1000004",),
        command=("docker", "compose", "exec", "-T", "atacante", "demo.sh", "capture-post"),
        simulated_lines=(
            "[SIMULATED REPLAY · Docker offline] Ejecutando re-escaneo de verificación post-hardening...",
            "1524/tcp closed ingreslock",
            "3306/tcp closed mysql",
            "5432/tcp closed postgresql",
            "21/tcp   open   ftp (ftp-anon: sin código 230 — bloqueado)",
            "80/tcp   open   http (http-trace: deshabilitado)",
            "25/tcp   open   smtp (ssl-poodle / ssl-dh-params: sin VULNERABLE)",
            "[OK] Superficie reducida: 21 -> 12 puertos abiertos (-43%) · 7/7 controles mitigados",
        ),
        refresh_cache_after=True,
    ),
}


def list_actions() -> list[dict[str, Any]]:
    return [
        {
            "id": a.id,
            "title": a.title,
            "short_label": a.short_label,
            "phase": a.phase,
            "academic_ref": a.academic_ref,
            "description": a.description,
            "expected_sids": list(a.expected_sids),
            "command_preview": " ".join(a.command),
        }
        for a in ALLOWED_ACTIONS.values()
    ]


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


async def stream_action_sse(action_id: str) -> AsyncIterator[str]:
    """Stream stdout/stderr of an allowlisted lab action via Server-Sent Events."""
    action = ALLOWED_ACTIONS[action_id]
    containers = is_docker_lab_running()
    live_ready = containers["objetivo"] and containers["atacante"]

    yield _sse(
        "start",
        {
            "action_id": action.id,
            "title": action.title,
            "mode": "live" if live_ready else "simulated_offline",
            "command": " ".join(action.command),
        },
    )

    if not live_ready:
        for line in action.simulated_lines:
            yield _sse("line", {"text": line})
            await asyncio.sleep(0.28)
        yield _sse("done", {"action_id": action.id, "exit_code": 0, "mode": "simulated_offline"})
        return

    try:
        proc = await asyncio.create_subprocess_exec(
            *action.command,
            cwd=str(REPO_ROOT),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert proc.stdout is not None
        while True:
            raw_line = await proc.stdout.readline()
            if not raw_line:
                break
            text = ANSI_RE.sub("", raw_line.decode("utf-8", errors="replace")).rstrip("\r\n")
            yield _sse("line", {"text": text})

        exit_code = await proc.wait()
        if exit_code == 0 and action.refresh_cache_after:
            yield _sse("line", {"text": "[PurpleLens] Actualizando caché Antes/Después desde data/evidencias/post/..."})
            rebuild_triage_cache(fetch_online=False)

        yield _sse("done", {"action_id": action.id, "exit_code": exit_code, "mode": "live"})
    except OSError as exc:
        yield _sse("error", {"message": f"Error ejecutando acción permitida: {exc}"})
        yield _sse("done", {"action_id": action.id, "exit_code": 1, "mode": "live"})
