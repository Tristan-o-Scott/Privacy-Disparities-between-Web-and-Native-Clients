# Experiment Notes and Artifacts
This repository contains the testbed and python analysis scripts used in the final project. No real traffic data is included in this repo, including packet captures, TLS key logs, results, app installers or VPN configs for privacy reasons, as real, signed-in accounts were used and the captures could reveal the experimental network. This testbed was designed so that anyone should be able to generate equivalent data following the steps outline.

The following Docker testbed environments were used within this experiment:

| Environment | System DNS | Chrome | What is captured |
| --- | --- | --- | --- |
| **E1** default | Plaintext DNS to 1.1.1.1 (port 53) | Default settings | Container network interface |
| **E2** encrypted DNS | DNS-over-TLS (Stubby) to 1.1.1.1 (port 853) | Secure DNS (to Cloudflare DoH) | Container network interface |
| **E3** VPN | Proton VPN's resolver (through a WireGuard tunnel) | Default settings | Outside **and** inside VPN tunnel |
---

Services for each environment: Discord, Slack, Spotify, Steam, Zoom.

The versions of the services tested at the time of the experiments were:

| Component | Version |
| --- | --- |
| Base Linux image | Ubuntu 24.04 |
| Google Chrome | 158.0.8127.88 |
| Discord | 1.0.171 |
| Slack | 4.53.292 |
| Spotify | 1.3.4.258 |
| Steam | 1.0.0.87 |
| Zoom | 7.2.5.6661 |
---

Each run: launch fresh container -> 30 second startup traffic -> perform 3 scripted actions -> allow 2 minutes idle -> close container


## Contents of Repo

This table outlines what experimental files are included in the repo:

| File | Purpose |
| --- | --- |
| `Dockerfile` | Base image: Ubuntu 24.04, virtual display + VNC, tshark, Stubby, audio traffic, the all the five apps signed in to automatically (both for native and in the Chrome browser). |
| `Dockerfile.vpn` | Adds WireGuard and iptables on top of the image with all the accounts signed in to (needed for E3). |
| `entrypoint.sh` | Starts Stubby (which is just for E2 only), the virtual display, VNC, audio, and the desktop inside the container. |
| `stubby.yml` | E2's DNS-over-TLS resolver configuration using Stubby. |
| `vpn-up.sh` | Brings up the WireGuard tunnel inside the container (for just E3 only). |
| `run.sh` | Starts a fresh Docker container in E1, E2 or E3. |
| `capture.sh` | Starts and stops tshark (including the inside-tunnel capture in E3). |
| `session.sh` | Runs one scripted session end-to-end and saves all its files during the capture. |
| `analyze.py` | Reads the captures and writes CSV summaries. |
| `ech_scan.sh` | Checks post-capture which observed hostnames publish ECH keys in DNS. |
| `results.py` | Turn CSV outputs into metrics, tables, and figures. |


## Requirements
### Software
- Docker on Linux: with the Docker Desktop, E3 needs WireGuard support in the Docker VM kernel.
- A VNC viewer: TigerVNC was used here.
- tshark on the host: this is for any manual checks of the packets (this is already inside the image for capturing).
- Python version 3.10+ for the packages used within these files:
```bash
pip install -r requirements.txt
```
- Accounts for Discord, Slack, Spotify, Steam, and Zoom.
- For E3, a WireGuard config from Proton VPN is needed (free plan will work), saved as `vpn/proton.conf` in the repo.



## 0. Building the Docker Image

Download the official Linux `.deb` installers for **Google Chrome, Discord, Slack, Steam, and Zoom** into a folder named `debs/` within this project folder (locally). Spotify should be installed from the Spotify apt repository during the image build (https://www.spotify.com/de-en/download/linux/).

To start building the base Docker image, in the command line do:
```bash
docker build -t netpriv:base \
  --build-arg SPOTIFY_KEY_URL="https://download.spotify.com/debian/pubkey_5384CE82BA52C83A.asc" .
```

Wait for the image to build.

---

Then, from the project folder:
```bash
./run.sh E1 setup netpriv:base
```
This should print:
```
Started E1 as 'setup'. Connect a VNC viewer to localhost:5901.
resolv.conf inside the container:
...
nameserver 1.1.1.1
```
You can confirm the container is running with `docker ps`.

Then, using TigerVNC:
```bash
vncviewer localhost:5901
```
---
### Inside Fluxbox Desktop: Sign in to Every Service

Right-click anywhere to open the desktop menu, then choose `Bash`.

#### Run Discord with:
```
discord &
```

#### Run Slack:
```
slack &
```

#### Run Spotify:
Spotify needs a D-Bus session.
```
dbus-launch spotify &
```
And if it doesn't open, kill the service and relaunch:
```
pkill -9 -f spotify
dbus-launch spotify &
```

#### Run Zoom:
Zoom also needs a D-Bus session.
```
dbus-launch zoom &
```
And if it doesn't open:
```
pgrep -a zoom
pkill -9 -f zoom
dbus-launch zoom &
```

#### Run Steam:
```
steam &
```
On the first launch, Steam may ask to install additional packages (and will be persistent with a pop-up if you don't do this step here). Install these packages as root from **your own terminal** (not the VNC terminal).
```bash
docker exec -u root netpriv apt-get update
docker exec -u root netpriv apt-get install -y <packages Steam lists>
```
Then launch Steam again (may take some time).

#### Run Chrome:
Then sign in to the same services in the Chrome web browser:
```
google-chrome &
```
Once everything is signed in, close all the apps from your own machine terminal:
```
docker exec netpriv pkill -u researcher -f "chrome|discord|slack|spotify|zoom|steam"
```
and save the image:
```
docker commit netpriv netpriv:loggedin
docker images | grep netpriv
```
> **Warning:** `netpriv:loggedin` contains your signed-in sessions, so never share this image with anyone!

#### E3 only: add the VPN layer
Put your specific Proton VPN WireGuard config into the folder at `vpn/proton.conf`, then add WireGuard to the signed-in image:
```bash
docker build -f Dockerfile.vpn -t netpriv:loggedin .
```

---
### 1. Running DNS E1 and E2 checks
To check if E1 works as expected:
```
./run.sh E1 check_e1

docker exec netpriv sh -c 'tshark -i eth0 -f "port 53 or port 853" -a duration:8 & sleep 2; dig example.com; wait'
```
This should have one plaintext query to 1.1.1.1 on port 53 (for example.com) and both of the addresses are readable.

To check E2:
```
./run.sh E2 check_e2

docker exec netpriv sh -c 'tshark -i eth0 -f "port 53 or port 853" -a duration:8 & sleep 2; dig example.com; wait'
```
This should have no port 53 packets, a TCP connection to 1.1.1.1 on port 853, a TLS handshake, then encrypted "Application data".

---
### 2. Running ECH checks (E1 & E2)

Start E2 and capture while Chrome vists some control sites:
```bash
./run.sh E2 setA_E2
./capture.sh start setA_E2
```

In Chrome (over VNC), first set Secure DNS: go to `chrome://settings/security`, turn on "Use secure DNS," and choose Cloudflare. Then visit, in order:
```
1. https://crypto.cloudflare.com/cdn-cgi/trace
2. https://cloudflare-ech.com
3. https://tls-ech.dev
4. https://defo.ie
5. https://example.com
```
The trace page should show `sni=encrypted`, and the ECH test pages should say ECH was used. Then stop the capture with:
```bash
./capture.sh stop
```

Repeat this with E1, but leave Chrome's Secure DNS as its default:
```bash
./run.sh E1 setA_E1
./capture.sh start setA_E1
```
and visit the same five sites above, and then stop the capture:
```bash
./capture.sh stop
```

Check if Chrome sent any plaintext DNS:
```bash
tshark -r captures/setA_E1.pcapng -Y "dns" -T fields -e ip.dst -e dns.qry.name | head -20
```

Check if and which hostnames were visible in the TLS handshakes (ECH sites will show a generic public name like `cloudflare-ech.com` rather than the real site):
```bash
tshark -r captures/setA_E1.pcapng -Y "tls.handshake.type == 1" -T fields -e ip.dst -e tls.handshake.extensions_server_name | head -30
```

Check if any of of the control sites leakin in the plaintext DNS:
```bash
tshark -r captures/setA_E1.pcapng -Y "dns.flags.response == 0" -T fields -e dns.qry.name \
  | sort | uniq -c | grep -E "ech|defo|example|crypto|cloudflare"
```
---

### 3. Running VPN checks (E3)
Run:
```bash
./run.sh E3 vpncheck_E3
```
The tunnel should come up and the printed public IP should belong to Proton (and not the network you are on). Confirm that nothing leaves the tunnel with:
```bash
./capture.sh start vpncheck_E3
docker exec netpriv dig example.com
./capture.sh stop
python3 analyze.py captures/vpncheck_E3.pcapng
```
The `VPN CHECK` section should only show one tunnel (UDP to Proton server on port 51820) and no leaks.

### 4. Capture data for native apps and web browsers
#### Labels
Each run should have the label: `service_client_environment_runNumber`. 

For example, `discord_native_E2_r2` is Discord run on the native desktop app in environment 2 on run 2. All baseline runs were done first (two runs for E1, E2, and E3 with no active traffic from the services).

---
#### Run design and order
The main study included 63 total runs: 5 services x 2 clients (web, native) x 3 environments x 2 trials, plus one Chrome only baseline per environment (3 runs). Each of these runs took about 4-5 minutes to complete by hand.

| | E1: default | E2: encrypted DNS | E3: VPN |
| --- | --- | --- | --- |
| Chrome-only baseline | `chromeidle_E1` | `chromeidle_E2` | `chromeidle_E3` |
| Each service, with web and native client | `r1`, `r2` | `r1`, `r2` | `r1`, `r2` |

For the order of runs, all the baselines came first. Then, all other runs were done in a randomized order, so that any time-dependent changes (like network conditions, app updates, etc.) were spread across different clients and environments.

---
#### Each run
Keep the VNC viewer open on `localhost:5901` for the whole duration of the run. Then run, for example:
```bash
./session.sh discord_native_E2_r2
```
`session.sh` will do the following:
1. Start a fresh Docker container in the right environment and start the capture.
2. Launch the client (Chrome at the service's web address or the native app).
3. Wait 30 seconds for startup traffic.
4. Ask for the experimenter to do the 3 scripted actions in the VNC window, then press `Enter`.
5. Wait 2 minutes for idl (no interactions should be done here).
6. Close everything, stop the packet capture, and save the files from the run locally.

For Zoom, `session.sh` also creates fake microphone input (steady 440 Hz tone) so that calls can start with real audio hardware and audio traffic can be captured.

Each run should have output files saved to `captures\<label>` with the following:
- `<label>_capture.pcapng`: this will be everything on the container network interface.
- `<label>_tunnel_.pcapng`: (E3 only) the traffic inside of the VPN tunnel.
- `<label>_tls_.keys`: the TLS session keys, if the client used `SSLKEYLOGFILE`.
- `<label>_meta.txt`: label, environment, timestamps, resolver, VPN endpoint, and app version information for the run.

#### Scripted actions
For each run, to keep the traffic consistent and comparable, do the same three actions in the web and native client of each service. The following actions were used for this study:

| Service | Action 1 | Action 2 | Action 3 |
| --- | --- | --- | --- |
| Discord | Open the test server | Send message containing "Hello world!" and the link to YouTube: https://youtu.be/xuCn8ux2gbs?si=zRP2uQ2Z48_X5Z3U​ | Join a voice channel for 20 seconds, then leave​ |
| Slack | Open the test channel |  Send message containing "Hello world!" and the link to YouTube: https://youtu.be/xuCn8ux2gbs?si=zRP2uQ2Z48_X5Z3U​ | Search for “test”, click on first result |
| Spotify | Search for a song: "Should I Stay or Should I Go"​ | Click and play it for about 30 seconds | Pause the song |
| Steam | Open the store page | Search for a game: "Portal 2" | Open "Portal 2" game page with the trailer and play it for 15 seconds​ |
| Zoom | Start a new meeting and start with video off and the microphone on | Turn share-screen on for about 20 seconds | End the meeting |

---
### 5. Analyze

Summarize every capture into CSV files with:
```bash
python3 analyze.py --csv results captures/*/*_capture.pcapng
```
This prints a per-capture summary including: plaintext DNS, DoT/DoH connections, TLS handshakes (with SNI and ECH), plain HTTP, other UDP and VPN leak checks (for E3). It then writes:
- `results/dns.csv`: every plaintext DNS query along with the the run, time, resolver, name, and record type information.
- `results/hellos.csv`: every TLS ClientHello (TCP and QUIC): SNI, ECH extension, real ECH, DoH, and TLS fingerprint.
- `results/udp.csv`: UDP destinations that aren't DNS and QUIC.
- `results/summary.csv`:  one row of totals for each run.

Then check which of the observed hostnames actually publish ECH keys:
```bash
chmod +x ech_scan.sh
./run.sh E1 echscan
./ech_scan.sh
```
and this writes `results/ech_capable.csv` to see which ECH connections were real.

The results now can be computed with:
```bash
python3 results.py
```
Where metrics are computed by:
- Having the runs grouped by label
- The web runs have Chrome's background traffic removed (from the Chrome-only baselines)
- The values are averaged across two runs
- TLS libraries are classified per handshake (Chrome is the same fingerprint seen in the web run, embedded Chromium is a different fingerprint but with the same ECH extension from Chromium, and non-Chromium is neither).

And `results.py` writes to `analysis/` the following metrics, tables, and figures:

| Output | Contents |
| --- | --- |
| `results/per_run_metrics.csv` | Every metric for every run (one row per run and observer) |
| `results/exposed_names.md` | The names each run exposed (per observer) |
| `tables/table1_by_client.csv` | What the local-network observer sees (per client and environment) with the DNS path, plaintext DNS names, hostnames in TLS, ECH-key lookups, real ECH, QUIC share, plain HTTP, raw-IP UDP, local broadcasts, and idle handshakes included |
| `tables/table2_web_vs_native.csv` | Web vs. native client of each service with the names exposed, plaintext DNS queries, and DNS path included |
| `tables/table3_ech.csv` | ECH use rate: connections that could use ECH vs. those that actually did |
| `tables/table4_vpn.csv` | Who can read the names with and without the VPN, plaintext DNS to the VPN resolver, leaks outside the tunnel |
| `figures/fig1_local_observer_exposure.png` | Heatmap of names a local-network observer reads from DNS and from TLS handshakes (per client and environment) |
| `figures/fig2_native_tls_stacks.png` | For each native app, the share of handshakes made by which kind of TLS library (Chrome, embedded Chromium, Non-Chromium) |
| `figures/fig3_vpn_visibility.png` | Names readable by the local network with and without the VPN |

---

The tables are written as `.csv` files into `analysis/tables` with the following metrics:
 
| Metric used in study | Column in `per_run_metrics.csv` |
| --- | --- |
| Plaintext DNS queries / names | `dns_queries` / `dns_names` |
| DNS path | `resolver_path` |
| ECH-key lookups | `https_rr` |
| Hostnames in handshakes | `sni_names` |
| Real ECH use rate | `real_ech` / `ech_rate` |
| Names exposed (in DNS + handshakes) | `exposed_names` |
| Raw-IP UDP destinations / local broadcasts | `media_udp_dsts` / `lan_broadcast_dsts` |
| Plain HTTP requests | `plain_http` |
| Tunnel leaks | `vpn_leaks` |
| Background activity (handshakes while idle) | `idle_handshakes` |
 
