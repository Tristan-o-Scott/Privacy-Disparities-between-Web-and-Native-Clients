#!/usr/bin/env python3

# Reads pcapng files directly (with no tshark needed) and reports, per capture:
#  - plaintext DNS queries (names, record types, resolver IPs)
#  - encrypted DNS: DoT connections (port 853) and DoH endpoints
#  - every TLS ClientHello, over TCP and over QUIC (QUIC Initials are decrypted with the public keys every observer can derive), 
#      with its visible SNI, whether it carries the ECH extension, and whether ECH was real (meaning that the hostname also publishes ECH key)
#  - plain HTTP requests, and UDP flows that are neither DNS nor QUIC (media, STUN)


import argparse, csv, hashlib, os, struct
from collections import Counter, defaultdict
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, hmac
import ipaddress

def is_private(addr):
    try:
        a = ipaddress.ip_address(addr)
        return a.is_private or a.is_link_local
    except ValueError:
        return False


def is_lan_only(addr):
    try:
        a = ipaddress.ip_address(addr)
        return a.is_multicast or addr.endswith(".255")
    except ValueError:
        return False
ECH_EXT = 0xFE0D
ECH_PUBLIC_NAMES = {"cloudflare-ech.com", "public.tls-ech.dev", "cover.defo.ie"}
DOH_HOSTS = {"cloudflare-dns.com", "chrome.cloudflare-dns.com", "one.one.one.one",
             "dns.google", "dns.quad9.net", "doh.opendns.com"}
QTYPES = {1: "A", 28: "AAAA", 65: "HTTPS", 64: "SVCB", 5: "CNAME", 12: "PTR", 16: "TXT", 33: "SRV"}


# pcapng reader
def read_pcapng(path):
    with open(path, "rb") as f:
        data = f.read()
    off, endian, links, tsres = 0, "<", [], []
    while off + 12 <= len(data):
        btype = struct.unpack_from(endian + "I", data, off)[0]
        if btype == 0x0A0D0D0A:
            bom = data[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            links, tsres = [], []
        blen = struct.unpack_from(endian + "I", data, off + 4)[0]
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1:
            links.append(struct.unpack_from(endian + "H", body, 0)[0])
            res = 1e-6
            o = 8
            while o + 4 <= len(body):
                code, ln = struct.unpack_from(endian + "HH", body, o)
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[o + 4]
                    res = 2 ** -(v & 0x7F) if v & 0x80 else 10 ** -v
                o += 4 + ((ln + 3) & ~3)
            tsres.append(res)
        elif btype == 6:
            iface, tsh, tsl, caplen, _ = struct.unpack_from(endian + "IIIII", body, 0)
            frame = body[20:20 + caplen]
            ts = ((tsh << 32) | tsl) * (tsres[iface] if iface < len(tsres) else 1e-6)
            yield ts, (links[iface] if iface < len(links) else 1), frame
        elif btype == 3:
            caplen = struct.unpack_from(endian + "I", body, 0)[0]
            yield 0.0, (links[0] if links else 1), body[4:4 + caplen]
        off += blen

def parse_ip(linktype, frame):
    if linktype == 1:  # ethernet
        if len(frame) < 14:
            return None
        et, o = struct.unpack_from("!H", frame, 12)[0], 14
        while et in (0x8100, 0x88A8) and len(frame) >= o + 4:
            et, o = struct.unpack_from("!H", frame, o + 2)[0], o + 4
        ip = frame[o:]
    elif linktype == 113:  # Linux
        et, ip = struct.unpack_from("!H", frame, 14)[0], frame[16:]
    elif linktype in (12, 14, 101, 228, 229):  # raw IP (for WireGuard tunnel)
        ip = frame
        et = 0x0800 if ip and ip[0] >> 4 == 4 else 0x86DD
    else:
        return None
    if et == 0x0800 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack_from("!H", ip, 2)[0]
        return (".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20])),
                ip[9], ip[ihl:total], 4)
    if et == 0x86DD and len(ip) >= 40:
        import ipaddress
        plen = struct.unpack_from("!H", ip, 4)[0]
        return (str(ipaddress.IPv6Address(ip[8:24])), str(ipaddress.IPv6Address(ip[24:40])),
                ip[6], ip[40:40 + plen], 6)
    return None


# DNS
def dns_name(msg, o, depth=0):
    labels, jumped, end = [], False, o
    while o < len(msg) and depth < 20:
        ln = msg[o]
        if ln == 0:
            o += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack_from("!H", msg, o)[0] & 0x3FFF
            if not jumped:
                end = o + 2
            jumped, o, depth = True, ptr, depth + 1
            continue
        labels.append(msg[o + 1:o + 1 + ln].decode("ascii", "replace"))
        o += 1 + ln
    return ".".join(labels), (end if jumped else o)

def parse_dns_query(payload):
    if len(payload) < 12:
        return None
    flags, qd = struct.unpack_from("!HH", payload, 2)
    if qd < 1:
        return None
    name, o = dns_name(payload, 12)
    qtype = struct.unpack_from("!H", payload, o)[0] if o + 2 <= len(payload) else 0
    return {"response": bool(flags & 0x8000), "name": name.lower(), "qtype": qtype}


# TLS ClientHello
GREASE = {0x0A0A + 0x1010 * i for i in range(16)}

def parse_client_hello(hs):
    if len(hs) < 4 or hs[0] != 1:
        return None
    ln = int.from_bytes(hs[1:4], "big")
    b = hs[4:4 + ln]
    if len(b) < 38:
        return None
    o = 2 + 32
    o += 1 + b[o] # session id
    if o + 2 > len(b):
        return None
    cs_len = struct.unpack_from("!H", b, o)[0]
    ciphers = [struct.unpack_from("!H", b, o + 2 + i)[0] for i in range(0, cs_len, 2)]
    o += 2 + cs_len
    o += 1 + b[o]
    exts, sni, alpn, ech_type = [], "", "", None
    if o + 2 <= len(b):
        end = o + 2 + struct.unpack_from("!H", b, o)[0]
        o += 2
        while o + 4 <= min(end, len(b)):
            et, el = struct.unpack_from("!HH", b, o)
            ed = b[o + 4:o + 4 + el]
            exts.append(et)
            if et == 0 and len(ed) >= 5:
                nl = struct.unpack_from("!H", ed, 3)[0]
                sni = ed[5:5 + nl].decode("ascii", "replace").lower()
            elif et == 16 and len(ed) >= 3:
                alpn = ed[3:3 + ed[2]].decode("ascii", "replace")
            elif et == ECH_EXT and ed:
                ech_type = ed[0]
            o += 4 + el
    real_ext = sorted(e for e in exts if e not in GREASE)
    real_cs = sorted(c for c in ciphers if c not in GREASE)
    fp_src = ",".join(map(str, real_cs)) + "|" + ",".join(map(str, real_ext))
    return {"sni": sni, "alpn": alpn, "exts": exts, "has_ech_ext": ECH_EXT in exts,
            "ech_type": ech_type,
            "fingerprint": hashlib.sha256(fp_src.encode()).hexdigest()[:12],
            "n_ext": len(real_ext), "n_ciphers": len(real_cs)}

def client_hello_from_tls_stream(stream):
    hs, o = b"", 0
    while o + 5 <= len(stream) and stream[o] == 22:
        rl = struct.unpack_from("!H", stream, o + 3)[0]
        hs += stream[o + 5:o + 5 + rl]
        o += 5 + rl
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            break
    return parse_client_hello(hs) if hs else None


# QUIC Initial decryption
QUIC_V1 = 0x00000001
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

def hkdf_extract(salt, ikm):
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()

def hkdf_expand_label(secret, label, length):
    full = b"tls13 " + label
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    out, t, i = b"", b"", 1
    while len(out) < length:
        h = hmac.HMAC(secret, hashes.SHA256())
        h.update(t + info + bytes([i]))
        t = h.finalize()
        out += t
        i += 1
    return out[:length]

def quic_client_keys(dcid):
    init = hkdf_extract(QUIC_V1_SALT, dcid)
    cs = hkdf_expand_label(init, b"client in", 32)
    return (hkdf_expand_label(cs, b"quic key", 16),
            hkdf_expand_label(cs, b"quic iv", 12),
            hkdf_expand_label(cs, b"quic hp", 16))

def varint(b, o):
    if o >= len(b):
        raise IndexError
    ln = 1 << (b[o] >> 6)
    v = b[o] & 0x3F
    for i in range(1, ln):
        v = (v << 8) | b[o + i]
    return v, o + ln

def quic_initials(datagram):
    o = 0
    while o + 7 <= len(datagram):
        first = datagram[o]
        if not first & 0x80:
            return
        ver = struct.unpack_from("!I", datagram, o + 1)[0]
        p = o + 5
        dl = datagram[p]; dcid = datagram[p + 1:p + 1 + dl]; p += 1 + dl
        sl = datagram[p]; p += 1 + sl
        ptype = (first >> 4) & 0x03
        try:
            if ver == QUIC_V1 and ptype == 0:
                tl, p = varint(datagram, p)
                p += tl
            ln, p = varint(datagram, p)
        except IndexError:
            return
        if ver == QUIC_V1 and ptype == 0:
            yield dcid, datagram[o:p + ln], p - o
        o = p + ln

def decrypt_initial(pkt, pn_off, keys):
    key, iv, hp = keys
    sample = pkt[pn_off + 4:pn_off + 20]
    if len(sample) < 16:
        return None
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    first = pkt[0] ^ (mask[0] & 0x0F)
    pnl = (first & 0x03) + 1
    pn_bytes = bytes(pkt[pn_off + i] ^ mask[1 + i] for i in range(pnl))
    header = bytes([first]) + pkt[1:pn_off] + pn_bytes
    pn = int.from_bytes(pn_bytes, "big")
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    try:
        return AESGCM(key).decrypt(nonce, pkt[pn_off + pnl:], header)
    except Exception:
        return None

def crypto_frames(payload):
    o = 0
    while o < len(payload):
        ft = payload[o]
        try:
            if ft == 0x00 or ft == 0x01:
                o += 1
            elif ft in (0x02, 0x03):
                _, o = varint(payload, o + 1)
                _, o = varint(payload, o)
                cnt, o = varint(payload, o)
                _, o = varint(payload, o)
                for _ in range(cnt):
                    _, o = varint(payload, o)
                    _, o = varint(payload, o)
                if ft == 0x03:
                    for _ in range(3):
                        _, o = varint(payload, o)
            elif ft == 0x06:
                off, o = varint(payload, o + 1)
                ln, o = varint(payload, o)
                yield off, payload[o:o + ln]
                o += ln
            else:
                return
        except IndexError:
            return


# per capture analysis
def analyze(path):
    r = {"file": path, "packets": 0, "bytes": 0, "t0": None, "t1": None,
         "dns": [], "dot_conns": Counter(), "hellos": [], "http": [], "udp_other": Counter(),
         "flows": Counter()}
    tcp_streams = defaultdict(dict)
    tcp_isn = {}
    quic_keys, quic_crypto = {}, defaultdict(dict)
    quic_meta = {}
    for ts, lt, frame in read_pcapng(path):
        r["packets"] += 1
        r["bytes"] += len(frame)
        if ts:
            r["t0"] = ts if r["t0"] is None else min(r["t0"], ts)
            r["t1"] = ts if r["t1"] is None else max(r["t1"], ts)
        ip = parse_ip(lt, frame)
        if not ip:
            continue
        src, dst, proto, l4, ipv = ip
        outbound = is_private(src) and not is_private(dst) or (is_private(src) and is_lan_only(dst))
        if is_private(src):
            l4p = struct.unpack_from("!H", l4, 2)[0] if len(l4) >= 4 else 0
            r["flows"][("udp" if proto == 17 else "tcp" if proto == 6 else "icmp" if proto == 1 else str(proto),
                        dst, l4p if proto in (6, 17) else 0)] += len(frame)
        if proto == 17 and len(l4) >= 8:
            sp, dp = struct.unpack_from("!HH", l4, 0)
            pl = l4[8:]
            if 53 in (sp, dp):
                q = parse_dns_query(pl)
                if q and not q["response"] and dp == 53:
                    q.update(ts=ts, resolver=dst, ipv=ipv)
                    r["dns"].append(q)
            elif dp == 443 and outbound:
                flow = (src, sp, dst, dp)
                for dcid, pkt, pn_off in quic_initials(pl):
                    if flow not in quic_keys:
                        quic_keys[flow] = quic_client_keys(dcid)
                        quic_meta[flow] = ts
                    plain = decrypt_initial(pkt, pn_off, quic_keys[flow])
                    if plain:
                        for off, d in crypto_frames(plain):
                            quic_crypto[flow][off] = d
            elif 443 not in (sp, dp) and outbound:
                r["udp_other"][(dst, dp)] += len(pl)
        elif proto == 6 and len(l4) >= 20:
            sp, dp, seq = struct.unpack_from("!HHI", l4, 0)
            flags = l4[13]
            off = (l4[12] >> 4) * 4
            pl = l4[off:]
            if not outbound:
                continue
            flow = (src, sp, dst, dp)
            if flags & 0x02 and not flags & 0x10:
                tcp_isn[flow] = (seq + 1) & 0xFFFFFFFF
                if dp == 853:
                    r["dot_conns"][dst] += 1
            if pl and len(tcp_streams[flow]) < 40:
                tcp_streams[flow].setdefault(seq, (ts, pl))
    # TLS over TCP
    for flow, segs in tcp_streams.items():
        start = tcp_isn.get(flow, min(segs))
        stream, nxt, first_ts = b"", start, None
        while nxt in segs and len(stream) < 20000:
            ts, d = segs[nxt]
            first_ts = first_ts or ts
            stream += d
            nxt = (nxt + len(d)) & 0xFFFFFFFF
        if not stream:
            continue
        if stream[0] == 22:
            ch = client_hello_from_tls_stream(stream)
            if ch:
                ch.update(ts=first_ts, transport="tcp", dst=flow[2], port=flow[3])
                r["hellos"].append(ch)
        elif stream[:4] in (b"GET ", b"POST", b"HEAD", b"PUT "):
            line = stream.split(b"\r\n", 1)[0].decode("latin-1")
            host = ""
            for h in stream.split(b"\r\n"):
                if h.lower().startswith(b"host:"):
                    host = h[5:].strip().decode("latin-1")
            r["http"].append({"ts": first_ts, "dst": flow[2], "host": host, "request": line[:120]})
    # TLS over QUIC
    for flow, chunks in quic_crypto.items():
        data, nxt = b"", 0
        while nxt in chunks:
            data += chunks[nxt]
            nxt += len(chunks[nxt])
        ch = parse_client_hello(data)
        if ch:
            ch.update(ts=quic_meta[flow], transport="quic", dst=flow[2], port=flow[3])
            r["hellos"].append(ch)
    for h in r["hellos"]:
        h["real_ech"] = h["has_ech_ext"] and h["sni"] in ECH_PUBLIC_NAMES
        h["is_doh"] = h["sni"] in DOH_HOSTS and h["port"] == 443
        h["is_dot"] = h["port"] == 853
    r["hellos"].sort(key=lambda h: h["ts"] or 0)
    return r

# for E3 capture, the tunnel is the largest UDP flow. Everything else leaving the container is a leak (except local network broadcast)
def vpn_leaks(r):
    udp = [(b, k) for k, b in r["flows"].items() if k[0] == "udp" and not is_private(k[1])]
    if not udp:
        return None, [], []
    tunnel = max(udp)[1]
    leaks, lan = [], []
    for k, b in r["flows"].most_common():
        if k == tunnel:
            continue
        if is_lan_only(k[1]) or is_private(k[1]):
            lan.append((k, b)) # stays on the local network
        else:
            leaks.append((k, b)) # reached the internet outside the tunnel
    return tunnel, leaks, lan

def run_name(path):
    n = os.path.basename(path)
    for suffix in (".pcapng", ".pcap", "_capture"):
        if n.endswith(suffix):
            n = n[: -len(suffix)]
    return n

def is_outside_e3(name):
    return "_E3" in name and not name.endswith("_tunnel")


# for reporting
def report(r):
    name = run_name(r["file"])
    dur = (r["t1"] - r["t0"]) if r["t0"] else 0
    print("=" * 78)
    print(f"{name}   {r['packets']} packets, {r['bytes']/1e6:.1f} MB, {dur:.0f} s")
    print("=" * 78)
    dns = r["dns"]
    print(f"\nPLAINTEXT DNS: {len(dns)} queries, {len({d['name'] for d in dns})} distinct names")
    if dns:
        print("  resolvers:", dict(Counter(d["resolver"] for d in dns)))
        print("  types:    ", dict(Counter(QTYPES.get(d["qtype"], d["qtype"]) for d in dns)))
        for n, c in Counter(d["name"] for d in dns).most_common(25):
            print(f"    {c:3d}  {n}")
    hs = r["hellos"]
    print(f"\nDNS-over-TLS (port 853) connections: {sum(r['dot_conns'].values())} {dict(r['dot_conns'])}"
          f"  (TLS SNI: {dict(Counter(h['sni'] for h in hs if h['is_dot']))})")
    doh = [h for h in hs if h["is_doh"]]
    print(f"DoH connections (TLS to a known DoH host): {len(doh)} "
          f"{dict(Counter(h['sni'] for h in doh))}")
    print(f"\nTLS CLIENTHELLOS: {len(hs)} total "
          f"({sum(h['transport']=='tcp' for h in hs)} TCP, {sum(h['transport']=='quic' for h in hs)} QUIC)")
    print(f"  with ECH extension: {sum(h['has_ech_ext'] for h in hs)}   "
          f"real ECH (public-name SNI): {sum(h['real_ech'] for h in hs)}   "
          f"no SNI: {sum(not h['sni'] for h in hs)}")
    print(f"  distinct visible SNIs: {len({h['sni'] for h in hs})}")
    for (sni, tr, port), c in Counter((h["sni"] or "(none)", h["transport"], h["port"]) for h in hs).most_common(40):
        tag = " <- ECH" if sni in ECH_PUBLIC_NAMES else (" <- DoT" if port == 853 else "")
        print(f"    {c:3d}  {tr:4s}  {sni}{tag}")
    fps = Counter((h["fingerprint"], h["n_ciphers"], h["n_ext"], h["has_ech_ext"]) for h in hs)
    print(f"\n  TLS stack fingerprints: {len(fps)}")
    for (fp, nc, ne, ech), c in fps.most_common(8):
        ex = next(h["sni"] for h in hs if h["fingerprint"] == fp)
        print(f"    {c:3d}  {fp}  {nc} ciphers, {ne} exts, ECH ext={ech}  e.g. {ex}")
    print(f"\nPLAIN HTTP requests: {len(r['http'])}")
    for h in r["http"][:15]:
        print(f"    {h['dst']:15s} {h['host']}  {h['request']}")
    if is_outside_e3(name):
        tunnel, leaks, lan = vpn_leaks(r)
        print("\nVPN CHECK:")
        if tunnel:
            print(f"  tunnel: {tunnel[1]}:{tunnel[2]} ({r['flows'][tunnel]/1e6:.1f} MB)")
        print(f"  LEAKS outside the tunnel: {len(leaks)} destinations")
        for (pr, dst, dp), b in leaks[:15]:
            print(f"    {pr} {dst}:{dp}  {b} bytes")
        print(f"  local network only (broadcast/multicast, private addresses like VNC to the host): "
              f"{len(lan)} destinations")
        for (pr, dst, dp), b in lan[:10]:
            print(f"    {pr} {dst}:{dp}  {b} bytes")
    print(f"\nOTHER UDP (not DNS, not port 443): {len(r['udp_other'])} destinations")
    for (dst, dp), b in r["udp_other"].most_common(10):
        print(f"    {dst}:{dp}  {b} bytes")
    print()

# writing out to CSV files
def write_csv(results, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "dns.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["run", "ts", "resolver", "name", "qtype"])
        for r in results:
            run = run_name(r["file"])
            for d in r["dns"]:
                w.writerow([run, f"{d['ts']:.3f}", d["resolver"], d["name"], QTYPES.get(d["qtype"], d["qtype"])])
    with open(os.path.join(out_dir, "hellos.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "ts", "transport", "dst", "port", "sni", "alpn", "has_ech_ext",
                    "real_ech", "is_doh", "fingerprint", "n_ciphers", "n_ext"])
        for r in results:
            run = run_name(r["file"])
            for h in r["hellos"]:
                w.writerow([run, f"{h['ts']:.3f}", h["transport"], h["dst"], h["port"], h["sni"],
                            h["alpn"], h["has_ech_ext"], h["real_ech"], h["is_doh"],
                            h["fingerprint"], h["n_ciphers"], h["n_ext"]])
    with open(os.path.join(out_dir, "udp.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "dst", "port", "bytes", "local_network_only"])
        for r in results:
            run = run_name(r["file"])
            for (dst, dp), b in r["udp_other"].most_common():
                w.writerow([run, dst, dp, b, is_lan_only(dst)])
    with open(os.path.join(out_dir, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "packets", "seconds", "plain_dns_queries", "plain_dns_names",
                    "https_rr_queries", "dot_conns", "doh_conns", "hellos", "quic_hellos",
                    "ech_ext", "real_ech", "distinct_sni", "fingerprints", "plain_http", "udp_other_dsts", "vpn_leak_dsts"])
        for r in results:
            run = run_name(r["file"])
            hs = r["hellos"]
            w.writerow([run, r["packets"], round((r["t1"] or 0) - (r["t0"] or 0)), len(r["dns"]),
                        len({d["name"] for d in r["dns"]}), sum(d["qtype"] == 65 for d in r["dns"]),
                        sum(r["dot_conns"].values()), sum(h["is_doh"] for h in hs), len(hs),
                        sum(h["transport"] == "quic" for h in hs), sum(h["has_ech_ext"] for h in hs),
                        sum(h["real_ech"] for h in hs), len({h["sni"] for h in hs}),
                        len({h["fingerprint"] for h in hs}), len(r["http"]), len(r["udp_other"]),
                        (len(vpn_leaks(r)[1]) if is_outside_e3(run) else "")])

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--csv", metavar="OUT_DIR")
    a = ap.parse_args()
    results = []
    for p in a.files:
        r = analyze(p)
        results.append(r)
        report(r)
    if a.csv:
        write_csv(results, a.csv)
        print(f"CSV files written to {a.csv}/")