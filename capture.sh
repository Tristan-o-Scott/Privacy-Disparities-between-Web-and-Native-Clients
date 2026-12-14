#!/bin/bash
# Start or stop a packet capture on the container interface

set -e
case "$1" in
  start)
    [ -z "$2" ] && { echo "usage: ./capture.sh start <label>"; exit 1; }
    docker exec -d netpriv tshark -i eth0 -w "/captures/$2.pcapng"

    # E3: also capture inside the tunnel
    if [ "$(docker exec netpriv printenv MODE)" = "E3" ]; then
      docker exec -d netpriv tshark -i wg0 -w "/captures/$2_tunnel.pcapng"
      echo "Also capturing inside the tunnel to captures/$2_tunnel.pcapng"
    fi
    
    echo "$2  start  $(date -Iseconds)" >> captures/runlog.txt
    echo "Capturing to captures/$2.pcapng"
    ;;
  stop)
    docker exec netpriv pkill -INT tshark || true
    sleep 1
    echo "stop  $(date -Iseconds)" >> captures/runlog.txt
    echo "Capture stopped."
    ;;
  *)
    echo "usage: ./capture.sh start <label> | stop"; exit 1
    ;;
esac
