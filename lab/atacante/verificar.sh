#!/bin/bash
# Verificacion del laboratorio Purple Team TP3 (Grupo 5 · UTN FRRe)
# Ejecutar dentro de fc-atacante: verificar.sh

OK="\e[1;32m[OK]\e[0m"; FAIL="\e[1;31m[FALLA]\e[0m"; WARN="\e[1;33m[AVISO]\e[0m"
errores=0

echo "== Laboratorio Purple Team TP3 (Grupo 5) · verificacion =="

# 1. Nmap instalado
if v=$(nmap --version 2>/dev/null | head -1); then
  echo -e "$OK $v"
else
  echo -e "$FAIL nmap no esta instalado"; errores=$((errores+1))
fi

# 2. Scripts NSE + vulners + script propio
n=$(ls /usr/share/nmap/scripts/*.nse 2>/dev/null | wc -l)
if [ "$n" -gt 500 ]; then
  echo -e "$OK $n scripts NSE disponibles"
else
  echo -e "$FAIL solo $n scripts NSE"; errores=$((errores+1))
fi

if [ -f /usr/share/nmap/scripts/vulners.nse ]; then
  echo -e "$OK script vulners presente"
else
  echo -e "$FAIL falta vulners.nse"; errores=$((errores+1))
fi

if grep -q "ingreslock-root-check.nse" /usr/share/nmap/scripts/script.db 2>/dev/null; then
  echo -e "$OK script NSE propio 'ingreslock-root-check.nse' indexado en script.db"
else
  echo -e "$FAIL falta registrar ingreslock-root-check.nse en script.db"; errores=$((errores+1))
fi

# 3. Objetivo alcanzable (21, 80, 1524, 3306)
for p in 21 80 1524 3306; do
  if timeout 3 bash -c "echo > /dev/tcp/10.10.10.20/$p" 2>/dev/null; then
    echo -e "$OK objetivo 10.10.10.20 responde en el puerto $p"
  else
    echo -e "$WARN objetivo 10.10.10.20 no responde en el puerto $p (si ya aplicaste hardening, 1524/3306 cerrados es esperado)"
  fi
done

# 4. Suricata generando eve.json
if [ -f /suricata-logs/eve.json ]; then
  lines=$(wc -l < /suricata-logs/eve.json 2>/dev/null || echo 0)
  echo -e "$OK Suricata IDS activo (/suricata-logs/eve.json presente, $lines eventos)"
else
  echo -e "$WARN /suricata-logs/eve.json aun no creado (espera unos segundos a que Suricata inicie)"
fi

# 5. Salida a Internet para vulners
if curl -s -m 8 -o /dev/null -w "%{http_code}" https://vulners.com | grep -qE "^(2|3|4)"; then
  echo -e "$OK salida a vulners.com operativa"
else
  echo -e "$WARN sin acceso a vulners.com (modo offline disponible con cache KEV/EPSS)"
fi

# 6. Carpeta de evidencias escribible
if touch /evidencias/.prueba 2>/dev/null; then
  rm -f /evidencias/.prueba
  echo -e "$OK carpeta /evidencias escribible"
else
  echo -e "$FAIL /evidencias no es escribible"; errores=$((errores+1))
fi

echo
if [ "$errores" -eq 0 ]; then
  echo -e "\e[1;32mLaboratorio Purple Team listo para ejecutar demo.sh.\e[0m"
else
  echo -e "\e[1;31m$errores problema(s) detectados.\e[0m"
  exit 1
fi
