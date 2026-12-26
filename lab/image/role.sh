#!/bin/sh
# Start the service for one lab role. LAB_PASSWORD comes from the gitignored .env.
set -eu
# On the lab VM the address lives on a NIC moved into this container after start.
if [ -n "${LAB_WAIT_IP:-}" ]; then
  until ip -4 -o addr | grep -q "$LAB_WAIT_IP/"; do sleep 1; done
fi
case "$1" in
  web) exec python3 /opt/lab/web.py ;;
  ssh)
    echo "operator:${LAB_PASSWORD:?}" | chpasswd 2>/dev/null
    ssh-keygen -A >/dev/null
    exec /usr/sbin/sshd -D -e -o MaxStartups=100 -o PerSourcePenalties=no -o PasswordAuthentication=yes ;;
  dns) exec dnsmasq -k --no-resolv --no-hosts --log-facility=- --address=/tunnel.lab/10.77.0.10 \
         --address=/web-01.lab/10.77.0.20 --address=/files-01.lab/10.77.0.23 ;;
  files)
    printf '%s\n%s\n' "${LAB_PASSWORD:?}" "$LAB_PASSWORD" | smbpasswd -a -s operator >/dev/null
    chown operator /srv/share /srv/admin
    exec smbd -F --no-process-group -s /opt/lab/smb.conf ;;
  attacker) python3 /opt/lab/ftp_sink.py & exec python3 /opt/lab/c2.py ;;
  idle) exec sleep infinity ;;
  *) echo "unknown role $1" >&2; exit 2 ;;
esac
