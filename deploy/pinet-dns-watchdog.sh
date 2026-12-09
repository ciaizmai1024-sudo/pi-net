#!/bin/sh
# Remove PiNet's per-client DNS redirect rules when the DNS filter is not
# listening. Rule existence is read from iptables-save, never inferred from the
# exit status of iptables -C. Only rules carrying PiNet's own comment and the
# configured interface/client are touched.
set -eu
PORT=${PINET_DNS_FILTER_PORT:-15353}
IFACE=${PINET_AP_IFACE:-wlan0}
CLIENT=${PINET_DNS_CLIENT:-}
[ -n "$CLIENT" ] || { echo "PINET_DNS_CLIENT (client IPv4) is required" >&2; exit 2; }

udp_listeners=$(ss -lnuH "sport = :$PORT" 2>/dev/null | grep -c "$PORT" || true)
tcp_listeners=$(ss -lntH "sport = :$PORT" 2>/dev/null | grep -c "$PORT" || true)
rules=$(iptables-save -t nat 2>/dev/null | awk -v i="$IFACE" -v c="$CLIENT" '$1=="-A" && index($0,"-i "i) && index($0,"-s "c"/32") && index($0,"pinet-domain-filter")')

if [ -z "$rules" ]; then
    exit 0
fi
if [ "$udp_listeners" -gt 0 ] && [ "$tcp_listeners" -gt 0 ]; then
    exit 0
fi

printf '%s\n' "$rules" | while IFS= read -r rule; do
    [ -n "$rule" ] || continue
    # shellcheck disable=SC2086
    set -- ${rule#-A }
    if ! iptables -t nat -D "$@"; then
        logger -t pinet-dns-watchdog "failed to remove stale DNS redirect rule: $rule"
        exit 1
    fi
    logger -t pinet-dns-watchdog "removed stale DNS redirect rule (filter not listening)"
done
