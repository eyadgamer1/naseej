# Every lab role runs from this one image; role.sh picks the service.
FROM alpine:3.22
RUN apk add --no-cache openssh sshpass samba samba-client dnsmasq bind-tools nmap nmap-scripts hydra \
      curl python3 py3-pip tcpdump iproute2 \
 && pip install --no-cache-dir --break-system-packages sqlmap==1.9.6 pyftpdlib==2.0.1 \
 && adduser -D operator && mkdir -p /srv/share /srv/admin /srv/www /srv/loot /run/sshd
COPY . /opt/lab/
RUN chmod +x /opt/lab/role.sh
ENTRYPOINT ["/opt/lab/role.sh"]
