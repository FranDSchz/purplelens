# Maquina atacante TP3 Purple Team (Grupo 5 · UTN FRRe)
# Base oficial del docente (Alpine 3.20 + Nmap/NSE) + nc/ftp + NSE propio + demo.sh
FROM alpine:3.20

RUN apk add --no-cache \
      bash nmap nmap-scripts nmap-nselibs \
      netcat-openbsd lftp bind-tools curl jq ncurses less grep coreutils

# Instalar nuestro script NSE propio (solo lectura, categoria vuln + safe + auth)
COPY scripts/ingreslock-root-check.nse /usr/share/nmap/scripts/ingreslock-root-check.nse
RUN sed -i 's/\r$//' /usr/share/nmap/scripts/ingreslock-root-check.nse \
 && nmap --script-updatedb >/dev/null

# Instalar utilidades de verificacion y demo coreografiada
COPY verificar.sh /usr/local/bin/verificar.sh
COPY demo.sh /usr/local/bin/demo.sh
RUN sed -i 's/\r$//' /usr/local/bin/verificar.sh /usr/local/bin/demo.sh \
 && chmod +x /usr/local/bin/verificar.sh /usr/local/bin/demo.sh

ENV PS1="\[\e[1;31m\]atacante-g5\[\e[0m\]:\w# "
WORKDIR /evidencias
CMD ["bash"]
