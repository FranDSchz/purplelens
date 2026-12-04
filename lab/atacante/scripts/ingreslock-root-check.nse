local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local vulns = require "vulns"

description = [[
Detecta de forma segura (solo lectura) si el puerto 1524/tcp (ingreslock)
expone una bindshell con privilegios de root sin autenticacion, como ocurre
en Metasploitable 2.

El script se conecta al servicio, envia unicamente el comando de consulta 'id',
verifica si la respuesta contiene 'uid=0(root)', cierra limpiamente la sesion
con 'exit' (sin dejar procesos colgados ni modificar archivos) y emite un
hallazgo formal con CWE-306 y vector CVSS 3.1 (9.8 Critica).

Desarrollado por Grupo 5 (Benetucci, Maurel Garcete, Rodas, Sanchez)
Fundamentos de Ciberseguridad - UTN FRRe (Defensa TP3 - Puntos 2, 8 y 9).
]]

---
-- @usage
-- nmap -Pn -p 1524 --script ingreslock-root-check 10.10.10.20
--
-- @output
-- PORT     STATE SERVICE    VERSION
-- 1524/tcp open  bindshell  Metasploitable root shell
-- | ingreslock-root-check:
-- |   VULNERABLE:
-- |   Bindshell de root sin autenticacion en puerto 1524 (ingreslock)
-- |     State: VULNERABLE
-- |     IDs:  CWE:CWE-306
-- |     Risk factor: Critical  CVSSv3.1: 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
-- |       El puerto 1524/tcp entrega una shell interactiva como uid=0(root)
-- |       sin solicitar credenciales y sin registrar la sesion en wtmp/auth.log.
-- |     Exploit results:
-- |       Comando de solo lectura (id): uid=0(root) gid=0(root) groups=0(root)
-- |     Extra information:
-- |       Remediacion inmediata (Punto 15): deshabilitar 'ingreslock' en /etc/inetd.conf,
-- |       reiniciar inetd/xinetd, aislar con firewall y re-escanear con nmap -p 1524.
-- |     References:
-- |       https://cwe.mitre.org/data/definitions/306.html

author = "Grupo 5 - Fundamentos de Ciberseguridad (UTN FRRe)"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"vuln", "safe", "auth"}

portrule = shortport.port_or_service(1524, {"ingreslock", "bindshell"})

action = function(host, port)
  local vuln = {
    title = "Bindshell de root sin autenticacion en puerto 1524 (ingreslock)",
    state = vulns.STATE.NOT_VULN,
    IDS = {
      CWE = "CWE-306"
    },
    risk_factor = "High",
    scores = {
      CVSSv3 = "9.8 (Critica - AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)"
    },
    description = [[
El puerto 1524/tcp entrega una shell interactiva como uid=0(root) sin solicitar
usuario ni contrasena. Al abrir /bin/bash directo desde inetd sin pasar por PAM,
la sesion tampoco queda registrada en last/wtmp ni en auth.log.]],
    extra_info = [[
Remediacion inmediata (Punto 15): deshabilitar la entrada 'ingreslock' en
/etc/inetd.conf, reiniciar openbsd-inetd, bloquear 1524/tcp en firewall y
re-verificar con: nmap -Pn -p 1524 --script ingreslock-root-check <IP>]],
    references = {
      "https://cwe.mitre.org/data/definitions/306.html"
    }
  }

  local report = vulns.Report:new(SCRIPT_NAME, host, port)

  local socket = nmap.new_socket()
  socket:set_timeout(3500)

  local status, err = socket:connect(host, port)
  if not status then
    stdnse.debug1("No se pudo conectar al puerto 1524: %s", tostring(err))
    return nil
  end

  -- Consulta estrictamente de solo lectura
  local send_ok = socket:send("id\n")
  if not send_ok then
    socket:close()
    return nil
  end

  local collected = ""
  for _ = 1, 4 do
    local ok, data = socket:receive()
    if not ok or not data then
      break
    end
    collected = collected .. data
    if collected:match("uid=0%(root%)") then
      break
    end
  end

  -- Cierre limpio para no dejar procesos colgados en el servidor
  socket:send("exit\n")
  socket:close()

  local proof = collected:match("(uid=0%(root%)[^\r\n]*)")
  if proof then
    vuln.state = vulns.STATE.VULN
    vuln.exploit_results = {
      "Verificacion solo lectura (id): " .. proof
    }
    return report:make_output(vuln)
  end

  return nil
end
