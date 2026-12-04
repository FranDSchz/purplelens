#!/bin/bash
# =====================================================================
#  Script de Remediacion Verificable (Punto 15 - Grupo 5 · UTN FRRe)
#  Ejecutar dentro de fc-objetivo:
#    docker compose exec objetivo bash /usr/local/bin/harden_objetivo.sh
#
#  Aplica contencion inmediata + hardening corto plazo + reduccion de
#  superficie sobre Metasploitable 2 en Docker. Reversible en 1 comando
#  con: scripts/reset_demo.ps1
# =====================================================================

set -u

echo "=== [PUNTO 15] Iniciando remediacion en $(hostname) ==="

# 1. CONTENCION INMEDIATA: cerrar bindshell 1524 (ingreslock) y servicios legacy en /etc/inetd.conf
if [ -f /etc/inetd.conf ]; then
  cp -n /etc/inetd.conf /etc/inetd.conf.bak 2>/dev/null || true
  sed -i -r 's/^([[:space:]]*)(ingreslock|telnet|shell|login|exec)([[:space:]])/#\1\2\3/g' /etc/inetd.conf
  echo "[OK] Inmediata: ingreslock (1524) y legacy (telnet/rsh/rlogin/rexec) comentados en /etc/inetd.conf."
fi

# 2. CONTENCION INMEDIATA: deshabilitar login anonimo en vsftpd (puerto 21) y en PAM (/etc/pam.d/ftp)
if [ -f /etc/vsftpd.conf ]; then
  cp -n /etc/vsftpd.conf /etc/vsftpd.conf.bak 2>/dev/null || true
  if grep -qE '^#?anonymous_enable=' /etc/vsftpd.conf; then
    sed -i -r 's/^#?anonymous_enable=.*/anonymous_enable=NO/' /etc/vsftpd.conf
  else
    echo "anonymous_enable=NO" >> /etc/vsftpd.conf
  fi
  sed -i -r 's/^#?anon_upload_enable=.*/anon_upload_enable=NO/' /etc/vsftpd.conf
  sed -i -r 's/^#?anon_mkdir_write_enable=.*/anon_mkdir_write_enable=NO/' /etc/vsftpd.conf
fi
# Metasploitable 2 incluye 'auth sufficient pam_ftp.so' en /etc/pam.d/ftp que permite anonymous via PAM
if [ -f /etc/pam.d/ftp ]; then
  cp -n /etc/pam.d/ftp /etc/pam.d/ftp.bak 2>/dev/null || true
  sed -i -r 's/^([[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_ftp\.so)/#\1/' /etc/pam.d/ftp
fi
for u in anonymous ftp; do
  grep -qx "$u" /etc/ftpusers 2>/dev/null || echo "$u" >> /etc/ftpusers
done
echo "[OK] Inmediata: FTP anonimo bloqueado en vsftpd.conf + /etc/pam.d/ftp + /etc/ftpusers."

# Reiniciar xinetd (-inetd_compat gestiona tanto /etc/inetd.conf como /etc/xinetd.d/vsftpd)
if [ -x /etc/init.d/xinetd ]; then
  /etc/init.d/xinetd restart || true
fi
if [ -x /etc/init.d/openbsd-inetd ]; then
  /etc/init.d/openbsd-inetd restart 2>/dev/null || true
fi
echo "[OK] xinetd reiniciado -> puerto 1524 cerrado y FTP anonimo bloqueado."

# 3. CORTO PLAZO: MySQL root con contrasena fuerte y bind solo a localhost (127.0.0.1)
if command -v mysql >/dev/null 2>&1; then
  mysql -u root -e "SET PASSWORD FOR 'root'@'localhost' = PASSWORD('UTN_FRRe_G5_Hardened_2026!'); SET PASSWORD FOR 'root'@'%' = PASSWORD('UTN_FRRe_G5_Hardened_2026!'); FLUSH PRIVILEGES;" 2>/dev/null || true
fi
if [ -f /etc/mysql/my.cnf ]; then
  cp -n /etc/mysql/my.cnf /etc/mysql/my.cnf.bak 2>/dev/null || true
  if grep -qE '^#?bind-address' /etc/mysql/my.cnf; then
    sed -i -r 's/^#?bind-address.*/bind-address = 127.0.0.1/' /etc/mysql/my.cnf
  else
    sed -i '/\[mysqld\]/a bind-address = 127.0.0.1' /etc/mysql/my.cnf
  fi
  if [ -x /etc/init.d/mysql ]; then
    /etc/init.d/mysql restart || true
  fi
  echo "[OK] Corto plazo: MySQL root con contrasena fuerte y restringido a 127.0.0.1."
fi

# 4. CORTO PLAZO: Deshabilitar metodo HTTP TRACE en Apache
APACHE_CONF="/etc/apache2/apache2.conf"
if [ -f "$APACHE_CONF" ]; then
  cp -n "$APACHE_CONF" "${APACHE_CONF}.bak" 2>/dev/null || true
  if ! grep -qi "TraceEnable Off" "$APACHE_CONF"; then
    echo -e "\n# Hardening TP3 Grupo 5\nTraceEnable Off" >> "$APACHE_CONF"
  fi
  if [ -x /etc/init.d/apache2 ]; then
    /etc/init.d/apache2 reload || /etc/init.d/apache2 restart || true
  fi
  echo "[OK] Corto plazo: Metodo TRACE deshabilitado en Apache (TraceEnable Off)."
fi

# 5. CORTO PLAZO: Deshabilitar SSLv3 y cifrados anonimos/EXPORT/DH debiles en Postfix 2.5 (puerto 25)
if command -v postconf >/dev/null 2>&1; then
  postconf -e "smtpd_tls_security_level = encrypt" 2>/dev/null || true
  postconf -e "smtpd_tls_mandatory_protocols = TLSv1" 2>/dev/null || true
  postconf -e "smtpd_tls_mandatory_ciphers = high" 2>/dev/null || true
  postconf -e "smtpd_tls_exclude_ciphers = aNULL, eNULL, EXPORT, DES, RC4, MD5, PSK, aECDH, EXP, ADH, EDH" 2>/dev/null || true
  postconf -e "tls_high_cipherlist = HIGH:!aNULL:!eNULL:!EXPORT:!SSLv2:!SSLv3:!EDH:!DHE" 2>/dev/null || true
  postconf -e "tls_medium_cipherlist = HIGH:!aNULL:!eNULL:!EXPORT:!SSLv2:!SSLv3:!EDH:!DHE" 2>/dev/null || true
  postconf -e "tls_export_cipherlist = HIGH:!aNULL:!eNULL:!EXPORT:!SSLv2:!SSLv3:!EDH:!DHE" 2>/dev/null || true
  postfix reload 2>/dev/null || /etc/init.d/postfix restart 2>/dev/null || true
  echo "[OK] Corto plazo: Postfix reforzado (TLSv1 obligatorio, sin SSLv3 ni cifrados aNULL/EXPORT/DH debil)."
fi

# 6. MEDIANO PLAZO (superficie): Restringir PostgreSQL 8.3 a localhost + detener ProFTPD (2121) y UnrealIRCd (6667)
PG_CONF="/etc/postgresql/8.3/main/postgresql.conf"
if [ -f "$PG_CONF" ]; then
  cp -n "$PG_CONF" "${PG_CONF}.bak" 2>/dev/null || true
  sed -i -r "s/^#?listen_addresses.*/listen_addresses = 'localhost'/" "$PG_CONF"
  if [ -x /etc/init.d/postgresql-8.3 ]; then
    /etc/init.d/postgresql-8.3 restart || true
  fi
  echo "[OK] Mediano plazo: PostgreSQL 8.3 restringido a localhost (elimina exposicion de 5432/tcp en red)."
fi

for svc in proftpd; do
  if [ -x "/etc/init.d/$svc" ]; then
    "/etc/init.d/$svc" stop 2>/dev/null || true
  fi
done
pkill -f unrealircd 2>/dev/null || true
pkill -f proftpd 2>/dev/null || true
echo "[OK] Mediano plazo: ProFTPD (2121) y UnrealIRCd (6667) detenidos."

echo "=== Remediacion aplicada. Ejecuta 'demo.sh capture-post' desde fc-atacante ==="
