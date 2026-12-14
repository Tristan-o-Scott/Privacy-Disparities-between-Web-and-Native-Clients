#!/bin/bash

# starts the system resolver (E2 only), a virtual display with VNC, then the desktop

set -e
MODE="${MODE:-E1}"
LABEL="${LABEL:-session}"

rm -f /tmp/.X1-lock /tmp/.X11-unix/X1
rm -rf /tmp/pulse-* /home/researcher/.config/pulse/*-runtime 2>/dev/null || true
rm -f /home/researcher/.config/google-chrome/Singleton* 2>/dev/null || true

if [ "$MODE" = "E2" ]; then
  nohup stubby -C /etc/stubby/stubby.yml > /tmp/stubby.log 2>&1 &
  sleep 1
fi

Xvfb :1 -screen 0 1600x1000x24 > /tmp/xvfb.log 2>&1 &

# wait for the display to be ready
for i in $(seq 1 20); do
  [ -e /tmp/.X11-unix/X1 ] && break
  sleep 0.5
done

x11vnc -display :1 -forever -nopw -shared -rfbport 5900 > /tmp/x11vnc.log 2>&1 &

mkdir -p /captures && chmod 777 /captures

runuser -u researcher -- env \
  DISPLAY=:1 HOME=/home/researcher \
  SSLKEYLOGFILE="/captures/${LABEL}.keys" \
  bash -c "pulseaudio --start --exit-idle-time=-1 >/dev/null 2>&1; pactl load-module module-null-sink sink_name=dummy >/dev/null 2>&1; pactl set-default-sink dummy >/dev/null 2>&1; while true; do fluxbox >> /tmp/fluxbox.log 2>&1; echo \"fluxbox exited with \$? at \$(date)\" >> /tmp/fluxbox.log; sleep 1; done" &

exec sleep infinity