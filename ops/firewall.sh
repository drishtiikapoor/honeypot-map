#!/bin/sh
# Egress firewall for the Cowrie container (its own bridge: br-trap, 172.30.99.0/24).
# Cowrie may NOT open any new connection: not to the internet, not to private/AWS
# metadata ranges, not to the host. It can only reply to attackers (ESTABLISHED).
# Trade-off: bot downloads (wget/curl) fail, but the URLs are still logged.
# To allow public web downloads again, set ALLOW_WEB=1 below.
# Safe to run repeatedly.
set -e
BR=br-trap
ALLOW_WEB=0
IPT=iptables

$IPT -N COWRIE-EGRESS 2>/dev/null || $IPT -F COWRIE-EGRESS
$IPT -A COWRIE-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 224.0.0.0/4; do
  $IPT -A COWRIE-EGRESS -d "$net" -j DROP
done
if [ "$ALLOW_WEB" = 1 ]; then
  $IPT -A COWRIE-EGRESS -p tcp -m multiport --dports 80,443 -j RETURN
fi
$IPT -A COWRIE-EGRESS -j DROP

# Traffic leaving the container towards anywhere else (forwarded).
$IPT -C DOCKER-USER -i "$BR" -j COWRIE-EGRESS 2>/dev/null || $IPT -I DOCKER-USER 1 -i "$BR" -j COWRIE-EGRESS
# Traffic from the container to the host itself.
$IPT -C INPUT -i "$BR" -m conntrack --ctstate NEW -j DROP 2>/dev/null || $IPT -I INPUT 1 -i "$BR" -m conntrack --ctstate NEW -j DROP

echo "cowrie egress firewall applied"
