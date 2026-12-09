#!/bin/sh
# Disable PiNet DNS filtering immediately: remove this tool's redirect rules,
# then restart PiNet without enforcement. Idempotent; other rules untouched.
set -eu
enabled=0
[ -f /var/lib/pinet/dns-enforce ] && enabled=1
rm -f /var/lib/pinet/dns-enforce
rules=$(iptables-save -t nat 2>/dev/null | awk '$1=="-A" && index($0,"pinet-domain-filter")')
if [ -n "$rules" ]; then
    printf '%s\n' "$rules" | while IFS= read -r rule; do
        [ -n "$rule" ] || continue
        # shellcheck disable=SC2086
        set -- ${rule#-A }
        iptables -t nat -D "$@"
    done
fi
systemctl restart pinet-domain-filter.service
logger -t pinet-dns-disable "DNS filtering disabled (was_enabled=$enabled)"
