#!/bin/bash

# brings up the WireGuard tunnel inside the container and reads the config from /vpn/proton.conf

set -e
SRC=/vpn/proton.conf
[ -f "$SRC" ] || { echo "No VPN config at $SRC"; exit 1; }

if ! ip link add wgcheck type wireguard 2>/dev/null; then
  echo "WireGuard is not available in this kernel (Docker Desktop VM)."; exit 1
fi
ip link del wgcheck

# Prepare a container-friendly copy of the config:
#  - drop DNS line, the container's DNS is set by run.sh instead
#  - drop IPv6 entries, the container has no IPv6
mkdir -p /etc/wireguard

awk '
  /^[[:space:]]*DNS[[:space:]]*=/ { next }
  /^[[:space:]]*(Address|AllowedIPs)[[:space:]]*=/ {
    key = $0; sub(/[[:space:]]*=.*/, "", key)
    val = $0; sub(/^[^=]*=[[:space:]]*/, "", val)
    n = split(val, a, /[[:space:]]*,[[:space:]]*/); out = ""
    for (i = 1; i <= n; i++) if (a[i] !~ /:/ && a[i] != "") out = out (out == "" ? "" : ", ") a[i]
    print key " = " out; next
  }
  /^[[:space:]]*MTU[[:space:]]*=/ { has_mtu = 1 }
  { print }
  # Set a normal internet MTU, unless the config already has one
  /^\[Interface\]/ && !done { print "MTU = 1420"; done = 1 }
' "$SRC" > /etc/wireguard/wg0.conf

if [ "$(grep -c '^[[:space:]]*MTU[[:space:]]*=' /etc/wireguard/wg0.conf)" -gt 1 ]; then
  sed -i '0,/^MTU = 1420$/{/^MTU = 1420$/d}' /etc/wireguard/wg0.conf
fi
chmod 600 /etc/wireguard/wg0.conf

wg-quick up wg0 >/tmp/wg-quick.log 2>&1 || { cat /tmp/wg-quick.log; exit 1; }
echo "Tunnel is up:"
wg show wg0 | grep -E "endpoint|latest handshake|transfer" | sed 's/^/  /'