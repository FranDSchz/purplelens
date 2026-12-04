# Guion de Defensa Grupal — PurpleLens V2 (TP3 · Grupo 5 · UTN FRRe)

**Cátedra:** Fundamentos de Ciberseguridad · 5° Nivel ISI · Ing. Diego Bolatti (teoría) · Ing. Horacio Quindt (práctica)  
**Integrantes:** Benetucci, Ignacio · Maurel Garcete, Philippe · Rodas, Sebastián · Sánchez, Franco Damián  
**Duración objetivo:** 12 minutos + preguntas.

---

## 1. Preparación Previa (3 minutos antes de pasar al frente)

1. Abrir **Docker Desktop** (*Engine running*).
2. En PowerShell dentro de `C:\dev\purplelens`, resetear el laboratorio a estado limpio inicial:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\lab\scripts\reset_demo.ps1
   ```
3. Iniciar **PurpleLens**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\lab\scripts\start_purplelens.ps1
   ```
4. En el navegador (`http://127.0.0.1:8080`), hacer clic abajo a la izquierda en **`Modo Portfolio CV`** para activarlo como **`Modo Defensa UTN`** (muestra las etiquetas de los Puntos 1–16 y el crédito del Grupo 5).
5. **Plan B offline:** si Docker o el Wi-Fi fallaran en el aula, todo el frontend y los datos funcionan **100% offline** (el Workbench reproduce los escenarios en modo *Replay* y Suricata cambia a *Offline Snapshot* en 1 clic).

---

## 2. Cronograma Repartido (12 minutos · 4 Integrantes)

### Bloque 1 · Overview, Ruido vs. Triage Real y Scatter CVSS×EPSS (0:00 – 3:00)
**Orador:** Ignacio Benetucci  
**Vistas:** `Overview` → `Risk Triage`

- **Marco y arquitectura (40 s):** Presentar **PurpleLens**, construido sobre el laboratorio Docker oficial (`10.10.10.0/24`, Ley 26.388). Mostrar en `Overview` el **Risk Score Gauge (`100 → 28`)** y los 4 KPIs.
- **Tesis del ruido (`Risk Triage`, 2 min 20 s):**
  - Mostrar el embudo real (`225` CVE únicos ≥ 7.0 en Docker / `251` en el aula, liderados por PostgreSQL `126` y Apache `48`) y explicar por qué `vuln and safe` (34 de 105 scripts) protege producción.
  - Mostrar el **Scatter Plot interactivo CVSS × EPSS**:
    - Hacer clic en un diamante violeta (**CISA KEV** `CVE-2021-40438`, EPSS `99,99%`) → se abre el **Inspector Drawer** y se explica por qué incluso un KEV de `vulners` puede ser falso positivo (aplica a `mod_proxy` en Apache 2.4.48, no 2.2.8), igual que `CVE-2012-1823` (`mod_php` vs CGI en el Punto 5).
    - Contrastar con los dos anillos rojos arriba a la derecha (**Confirmados SIN CVE**: `1524` y `MySQL root`).

---

### Bloque 2 · CVSS 3.1 Interactivo + Script NSE Propio en Vivo (3:00 – 6:00)
**Orador:** Philippe Maurel Garcete  
**Vistas:** `CVSS 3.1 & NSE` → `Purple Workbench` (`Acto 2`)

- **Scoring sin CVE (1 min 15 s):** En `CVSS 3.1 & NSE`, mostrar los presets del Punto 9 (`1524` = `9.8`, `MySQL root` = `9.8`, `FTP anónimo` = `5.3`) y hacer clic en **`Escenario What-If`** (FTP anónimo con escritura y Scope Changed → sube en vivo a **`9.3 Crítica`**) demostrando dominio real de la especificación FIRST v3.1.
- **Script NSE propio (1 min 45 s):**
  - Mostrar el código Lua de `ingreslock-root-check.nse` (`categories = {"vuln", "safe", "auth"}`: consulta solo-lectura `id` y cierre limpio con `exit`).
  - Pasar a `Purple Workbench` y hacer clic en **`Acto 2 · NSE Propio`** → la terminal SSE embebida ejecuta Nmap en vivo (sin salir del navegador) y devuelve `State: VULNERABLE`, `CWE-306`, `CVSSv3: 9.8` mientras la topología SVG ilumina el flujo y sube `SID:1000001`.

---

### Bloque 3 · Blue Team en Vivo: Punto Ciego, Evasión IDS y MITRE ATT&CK (6:00 – 9:15)
**Orador:** Franco Damián Sánchez  
**Vistas:** `Purple Workbench` (`Acto 1` y `Acto 3`) → `MITRE ATT&CK`

- **Acto 1 — El Punto Ciego (1 min):** Hacer clic en **`Acto 1 · Punto Ciego`** dentro del Workbench. Mostrar en la consola que `last -n 5` registra `0` sesiones para el puerto `1524` (sin PAM), mientras el panel derecho dispara al instante **`SID:1000001`** (mejorado a origen `any` por principio **Zero Trust** para detectar movimiento lateral en LAN). Comentar brevemente el gráfico del Punto 10 (9 IPs del aula para 4 integrantes → escaneo fuera de alcance).
- **Acto 3 — Firma vs. Evasión vs. Comportamiento (1 min 30 s):** Hacer clic en **`Acto 3 · Evasión IDS`**:
  1. Paso 3A (UA por defecto de Nmap) → dispara **`SID:1000002`**.
  2. Paso 3B (`http.useragent` suplantado a Chrome) → **`SID:1000002` queda ciega**, pero dispara **`SID:1000003` comportamental** (ráfaga de 404). Hacer clic en la alerta `1000003` en el feed para abrir el **Inspector Drawer** y mostrar el User-Agent falso de Chrome capturado en `eve.json`.
- **Matriz MITRE ATT&CK (45 s):** Pasar a `MITRE ATT&CK` y mostrar las 6 técnicas mapeadas (`T1595.002`, `T1046`, `T1078`, `T1059.004`, `T1036`, `T1070`), destacando cómo el sensor IDS cubre los 3 puntos ciegos de logs locales.

---

### Bloque 4 · Hardening Verificable (Hallazgo PAM) y Cierre Gerencial + PDF (9:15 – 12:00)
**Orador:** Sebastián Rodas  
**Vistas:** `Hardening Diff` → `Executive Brief` → `Exportar PDF`

- **Remediación verificada (`Hardening Diff`, 1 min 45 s):**
  - Mostrar la reducción real de superficie (**`21 → 12` puertos, `-43%`**) y los **7/7 controles verificados** por XML de Nmap (`1524`, `3306` y `5432` cerrados en red; `http-trace` deshabilitado; SSLv3/DH débil eliminados en Postfix; 6 servicios legacy detenidos).
  - Contar el **hallazgo real de ingeniería con PAM**: al poner `anonymous_enable=NO` en `vsftpd.conf` y re-escanear, `ftp-anon` seguía dando `230` porque `/etc/pam.d/ftp` tenía `auth sufficient pam_ftp.so`. El re-escaneo detectó el bypass y permitió cerrarlo de verdad — demostrando por qué nunca alcanza con remediar sin verificar.
- **Cierre Gerencial (`Executive Brief`, 1 min):**
  - Leer las **3 líneas sin tecnicismos del Punto 16** mostrando la transición **`CRÍTICO (100/100) → CONTROLADO (28/100)`** (aclarando honestamente el riesgo residual EoL que requiere migración).
  - Mostrar el botón **`Exportar Informe PDF`** (genera el informe formal en tema claro listo para entregar a gerencia).

---

## 3. Banco Rápido de Preguntas Difíciles de Defensa

1. **¿Por qué `CVE-2011-2523` (vsftpd) tiene EPSS ~97,7% pero KEV = No?** → KEV lista explotación activa empresarial/federal actual; vsftpd 2.3.4 fue un backdoor de 48h en 2011 muy escaneado en honeypots/labs (sube EPSS), pero no amenaza activa en producción moderna.
2. **¿Por qué cambiaron `$EXTERNAL_NET` a `any` en Suricata `sid:1000001`?** → Principio **Zero Trust**: si un equipo ya está dentro de la LAN (movimiento lateral), `$EXTERNAL_NET` no matchea; `any` detecta tráfico este-oeste.
3. **¿Cómo evitan Command Injection si el Workbench ejecuta Docker desde el navegador?** → `runner.py` usa una **allowlist cerrada** de 5 IDs predefinidos con `shell=False` (`create_subprocess_exec`), cero parámetros de usuario en comandos, servidor limitado a `127.0.0.1` y tests automáticos en `tests/test_api.py` verificando rechazo HTTP `400`/`404`.
4. **¿Por qué apareció `CVE-2021-40438` en KEV y no entró al Top 3?** → Es un falso positivo de correlación de versión (`mod_proxy` en Apache 2.4.48 vs 2.2.8); priorizamos accesos **confirmados hoy** (`1524` y `MySQL root`) sobre inferencias de banner.
5. **¿El servidor quedó listo para producción tras el hardening?** → No: se eliminaron los accesos críticos sin clave y se bajó un 43% la superficie, pero persiste riesgo residual por SO/servicios EoL (`28/100`) que exigen migración y segmentación de red (mediano plazo).
