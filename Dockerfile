FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

# desktop (virtual display + VNC)
RUN dpkg --add-architecture i386 && apt-get update && apt-get install -y \
      ca-certificates curl gnupg wget dbus-x11 \
      xvfb x11vnc fluxbox xterm \
      tshark dnsutils stubby iproute2 iputils-ping procps \
      pulseaudio fonts-liberation libgl1 libgl1:i386 \
    && rm -rf /var/lib/apt/lists/*

ARG SPOTIFY_KEY_URL=""
RUN if [ -n "$SPOTIFY_KEY_URL" ]; then \
      curl -fsSL "$SPOTIFY_KEY_URL" | gpg --dearmor -o /etc/apt/trusted.gpg.d/spotify.gpg && \
      echo "deb https://repository.spotify.com stable non-free" > /etc/apt/sources.list.d/spotify.list && \
      apt-get update && apt-get install -y spotify-client && rm -rf /var/lib/apt/lists/*; \
    fi

# official .deb in ./debs
COPY debs/ /tmp/debs/
RUN apt-get update && apt-get install -y /tmp/debs/*.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/debs

RUN useradd -m -s /bin/bash researcher

COPY stubby.yml /etc/stubby/stubby.yml

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
