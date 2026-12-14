#!/bin/bash

# start a fresh container for one environment

set -e
MODE="$1"; LABEL="$2"; IMAGE="${3:-netpriv:loggedin}"
if [ -z "$MODE" ] || [ -z "$LABEL" ]; then
  echo "usage: ./run.sh E1|E2|E3 <label> [image]"; exit 1
fi

EXTRA=()
if [ "$MODE" = "E2" ]; then
  DNS=127.0.0.1
elif [ "$MODE" = "E3" ]; then
  [ -f vpn/proton.conf ] || { echo "E3 needs the WireGuard config at ./vpn/proton.conf"; exit 1; }

  # use the VPN provider resolver (first IPv4 address on the config DNS line)
  DNS=$(grep -i '^[[:space:]]*DNS[[:space:]]*=' vpn/proton.conf | head -1 | sed 's/^[^=]*=//' \
        | tr ',' '\n' | tr -d ' ' | grep -v ':' | head -1)
  DNS="${DNS:-10.2.0.1}"
  EXTRA=(--sysctl net.ipv4.conf.all.src_valid_mark=1 -v "$PWD/vpn:/vpn:ro")
else
  DNS=1.1.1.1
fi

mkdir -p captures
docker rm -f netpriv >/dev/null 2>&1 || true

docker run -d --name netpriv \
  --network bridge --dns "$DNS" \
  -e MODE="$MODE" -e LABEL="$LABEL" \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  --security-opt seccomp=unconfined --shm-size 2g \
  --memory 3g \
  --hostname netpriv-testbed \
  -p 127.0.0.1:5901:5900 \
  -v "$PWD/captures:/captures" \
  "${EXTRA[@]}" \
  "$IMAGE"

if [ "$MODE" = "E2" ]; then
  # set Chrome's Secure DNS to Cloudflare (same as choosing it in settings)
  docker exec netpriv sh -c 'mkdir -p /etc/opt/chrome/policies/managed && echo "{\"DnsOverHttpsMode\": \"secure\", \"DnsOverHttpsTemplates\": \"https://chrome.cloudflare-dns.com/dns-query\"}" > /etc/opt/chrome/policies/managed/doh.json'
  echo "Chrome Secure DNS set to Cloudflare."
fi

if [ "$MODE" = "E3" ]; then
  sleep 2
  docker exec netpriv vpn-up || { echo "VPN failed to start. Not continuing."; exit 1; }
  echo "Public IP seen by websites, and should be Proton's! $(docker exec netpriv curl -s --max-time 10 https://api.ipify.org)"
fi

echo "Started $MODE as '$LABEL'. Connect a VNC viewer to localhost:5901."
echo "resolv.conf inside the container:"
sleep 2
docker exec netpriv cat /etc/resolv.conf