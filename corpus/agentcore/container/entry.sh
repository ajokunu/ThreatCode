#!/bin/sh
# Entry point of the dependency phase, the only phase with a network.
#
# It starts as root with CAP_NET_ADMIN, closes the network down to what installing
# dependencies needs, then gives up root and every capability for good and runs the
# command it was given as the unprivileged account. Nothing a sample controls runs
# before the drop.
#
# Allowed afterwards: DNS to the resolvers in /etc/resolv.conf, and TCP 443 to public
# addresses. Refused: every private, loopback, link-local, carrier-grade NAT and
# multicast range (which covers the host, the local network, other containers and
# cloud metadata addresses), every other port, and all IPv6. A refused packet is
# answered with "administratively prohibited", so that a refusal by this firewall
# can be told from a refusal by a host that was reached.
set -eu

if [ "$(id -u)" != "0" ]; then
    echo "entry.sh: must start as root to close the network down" >&2
    exit 96
fi

iptables -F OUTPUT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for resolver in $(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ { print $2 }' /etc/resolv.conf); do
    iptables -A OUTPUT -d "${resolver}" -p udp --dport 53 -j ACCEPT
    iptables -A OUTPUT -d "${resolver}" -p tcp --dport 53 -j ACCEPT
done
for range in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
    192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
    iptables -A OUTPUT -d "${range}" -j REJECT --reject-with icmp-admin-prohibited
done
iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT
iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited
iptables -P OUTPUT DROP

if ip6tables -F OUTPUT 2>/dev/null; then
    ip6tables -A OUTPUT -o lo -j ACCEPT
    ip6tables -A OUTPUT -j REJECT
    ip6tables -P OUTPUT DROP
fi

exec setpriv --reuid 10001 --regid 10001 --clear-groups \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- "$@"
