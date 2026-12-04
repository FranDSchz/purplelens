# Sensor IDS Suricata out-of-band para el laboratorio TP3 (Grupo 5)
FROM alpine:3.20

RUN apk add --no-cache suricata bash jq \
 && mkdir -p /var/log/suricata /etc/suricata/rules /var/run/suricata

CMD ["suricata", "-c", "/etc/suricata/suricata.yaml", "-i", "eth0", "-k", "none"]
