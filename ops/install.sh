#!/bin/sh
# Installs the egress firewall (applied at boot, after Docker) and the daily cleanup timer.
# Run on the server from the repo folder:  sudo sh ops/install.sh
set -e
cd "$(dirname "$0")"

install -m 755 firewall.sh /usr/local/sbin/honeypot-firewall
install -m 755 cleanup.sh  /usr/local/sbin/honeypot-cleanup

cat > /etc/systemd/system/honeypot-firewall.service <<'UNIT'
[Unit]
Description=Honeypot: block Cowrie from private networks and non-web ports
After=docker.service
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/honeypot-firewall

[Install]
WantedBy=multi-user.target docker.service
UNIT

cat > /etc/systemd/system/honeypot-cleanup.service <<'UNIT'
[Unit]
Description=Honeypot: delete old logs, recordings, downloads and Docker cache

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/honeypot-cleanup
UNIT

cat > /etc/systemd/system/honeypot-cleanup.timer <<'UNIT'
[Unit]
Description=Run honeypot cleanup daily

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
UNIT

# Harden the REAL SSH (port 22222): no root, no forwarding/tunnels, only the ubuntu user.
cat > /etc/ssh/sshd_config.d/10-honeypot-hardening.conf <<'CONF'
PermitRootLogin no
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTunnel no
AllowUsers ubuntu
MaxAuthTries 3
CONF
sshd -t                       # refuse to continue if the SSH config is broken
systemctl reload ssh

# Cap the system journal too.
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=200M\n' > /etc/systemd/journald.conf.d/honeypot.conf
systemctl restart systemd-journald

systemctl daemon-reload
systemctl enable --now honeypot-firewall.service honeypot-cleanup.timer
systemctl restart honeypot-firewall.service
echo "installed"
