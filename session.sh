#!/bin/bash

# runs one scripted capture session end to end

set -e

NATIVE_slack="slack"
NATIVE_discord="discord"
NATIVE_spotify="dbus-launch spotify"
NATIVE_steam="steam"
NATIVE_zoom="dbus-launch zoom"
CHROME="google-chrome"

WEB_slack="https://app.slack.com"
WEB_discord="https://discord.com/app"
WEB_spotify="https://open.spotify.com"
WEB_steam="https://store.steampowered.com"
WEB_zoom="https://zoom.us/signin"


LABEL="$1"
[ -z "$LABEL" ] && { echo "usage: ./session.sh <service_client_env_run>"; exit 1; }
SERVICE=$(echo "$LABEL" | cut -d_ -f1)
CLIENT=$(echo "$LABEL" | cut -d_ -f2)
ENV=$(echo "$LABEL" | cut -d_ -f3)

# Chrome-idle labels have two parts (chromeidle_E1) rather than 4 (for normal runs)
if [ "$SERVICE" = "chromeidle" ]; then ENV="$CLIENT"; CLIENT="web"; fi
if [ "$ENV" != "E1" ] && [ "$ENV" != "E2" ] && [ "$ENV" != "E3" ]; then
  echo "Couldn't read E1, E2 or E3 from label '$LABEL'. Expected something like discord_native_E2_r2 or chromeidle_E1."; exit 1
fi

in_box() {
  docker exec -u researcher -e DISPLAY=:1 -e HOME=/home/researcher \
    -e SSLKEYLOGFILE="/captures/${LABEL}.keys" netpriv bash -c "$*"
}

./run.sh "$ENV" "$LABEL"
sleep 3

# Zoom only: a fake microphone that plays a steady 440 Hz tone
if [ "$SERVICE" = "zoom" ]; then
  in_box "pulseaudio --start --exit-idle-time=-1 >/dev/null 2>&1; \
    pactl load-module module-sine-source source_name=fakemic frequency=440 >/dev/null && \
    pactl set-default-source fakemic && echo '>> Fake microphone (440 Hz tone) ready for Zoom.'" \
    || echo ">> Warning: couldn't create the fake microphone; check the audio service."
fi
./capture.sh start "$LABEL"
T_START=$(date -Iseconds)
T_ACTIONS="(none)"
echo "$T_START $LABEL launch" >> captures/runlog.txt

if [ "$SERVICE" = "chromeidle" ]; then
  in_box "$CHROME about:blank > /dev/null 2>&1 &"
  echo ">> Chrome idle baseline: don't touch anything for 3 minutes."
  sleep 180
else
  if [ "$CLIENT" = "native" ]; then
    CMD_VAR="NATIVE_${SERVICE}"; in_box "${!CMD_VAR} > /dev/null 2>&1 &"
  else
    URL_VAR="WEB_${SERVICE}"; in_box "$CHROME ${!URL_VAR} > /dev/null 2>&1 &"
  fi
  echo ">> Launched $SERVICE ($CLIENT) in $ENV. Waiting 30 seconds for startup traffic..."
  sleep 30
  echo ">> Do the three scripted actions for $SERVICE in the VNC window."
  read -p ">> Press Enter here as soon all three have been done. "
  T_ACTIONS=$(date -Iseconds)
  echo "$T_ACTIONS $LABEL actions-done" >> captures/runlog.txt
  echo ">> Idle period: don't touch anything for 2 minutes."
  sleep 120
fi

docker exec netpriv pkill -u researcher -f "chrome|discord|slack|spotify|zoom|steam" || true
sleep 10
./capture.sh stop
T_END=$(date -Iseconds)
echo "$T_END $LABEL done" >> captures/runlog.txt

# Gather this run's files into captures/<label>/ (a rerun will replace the old folder)
DIR="captures/$LABEL"
rm -rf "$DIR"; mkdir -p "$DIR"
mv "captures/$LABEL.pcapng" "$DIR/${LABEL}_capture.pcapng"
[ -f "captures/${LABEL}_tunnel.pcapng" ] && mv "captures/${LABEL}_tunnel.pcapng" "$DIR/${LABEL}_tunnel.pcapng"
if [ -s "captures/$LABEL.keys" ]; then
  mv "captures/$LABEL.keys" "$DIR/${LABEL}_tls.keys"
else
  rm -f "captures/$LABEL.keys"
fi
{
  echo "label:        $LABEL"
  echo "service:      $SERVICE"
  echo "client:       $CLIENT"
  echo "environment:  $ENV"
  echo "start:        $T_START"
  echo "actions done: $T_ACTIONS"
  echo "end:          $T_END"
  echo "resolv.conf:  $(docker exec netpriv cat /etc/resolv.conf | grep nameserver)"
  [ "$ENV" = "E3" ] && echo "vpn endpoint: $(docker exec netpriv wg show wg0 endpoints 2>/dev/null | awk '{print $2}')"
  echo "versions:"
  docker exec netpriv dpkg-query -W -f='  ${Package} ${Version}\n' 2>/dev/null \
    | grep -E "chrome|discord|slack|spotify|zoom|steam" || true
} > "$DIR/${LABEL}_meta.txt"

echo ">> Done: $DIR/ ($(ls "$DIR" | tr '\n' ' '))."