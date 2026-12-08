#!/bin/sh
# Egress firewall for the Cowrie container (its own bridge: br-trap, 172.30.99.0/24).
# - Cowrie may only open NEW connections to PUBLIC IPs on TCP 80/443 (for bot downloads).
# - No private/link-local/loopback ranges (VPC, AWS metadata, other containers).
# - No new connections from Cowrie to the host itself (e.g. real SSH on 22222).
# Replies to attackers (ESTABLISHED) are always allowed. Safe to run repeatedly.
set -e
BR=br-trap
IPT=iptables

$IPT -N COWRIE-EGRESS 2>/dev/null || $IPT -F COWRIE-EGRESS
$IPT -A COWRIE-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 224.0.0.0/4; do
  $IPT -A COWRIE-EGRESS -d "$net" -j DROP
done
$IPT -A COWRIE-EGRESS -p tcp -m multiport --dports 80,443 -j RETURN
$IPT -A COWRIE-EGRESS -j DROP

# Traffic leaving the container towards anywhere else (forwarded).
$IPT -C DOCKER-USER -i "$BR" -j COWRIE-EGRESS 2>/dev/null || $IPT -I DOCKER-USER 1 -i "$BR" -j COWRIE-EGRESS
# Traffic from the container to the host itself.
$IPT -C INPUT -i "$BR" -m conntrack --ctstate NEW -j DROP 2>/dev/null || $IPT -I INPUT 1 -i "$BR" -m conntrack --ctstate NEW -j DROP

echo "cowrie egress firewall applied"
