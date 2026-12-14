#!/usr/bin/env python3

# turn analyze.py CSV output into metrics, tables, and figures

#output (analysis/):
#  figures/
#  tables/
#  results/    per_run_metrics.csv (every metric for every run), exposed_names.md


import argparse, os, sys
from datetime import datetime

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

ECH_PUBLIC_NAMES = {"cloudflare-ech.com", "public.tls-ech.dev", "cover.defo.ie"}
SERVICE_ORDER = ["discord", "slack", "spotify", "steam", "zoom"]
SERVICE_NAME = {"discord": "Discord", "slack": "Slack", "spotify": "Spotify", "steam": "Steam",
                "zoom": "Zoom", "chromeidle": "Chrome alone"}
ENV_NAME = {"E1": "E1 default", "E2": "E2 encrypted DNS", "E3": "E3 VPN"}

INK, INK2, GRID, SURFACE = "#191919", "#666666", "#e6e6e6", "#ffffff"
SERIES = ["#257de0", "#f47230", "#00b894"]
BLUE_RAMP = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
    "xtick.color": INK2, "ytick.color": INK2, "text.color": INK, "axes.titlesize": 10,
    "axes.titleweight": "bold", "axes.titlecolor": INK, "figure.facecolor": SURFACE,
    "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
})


# loading
def parse_run(run):
    tunnel = run.endswith("_tunnel")
    base = run[:-7] if tunnel else run
    parts = base.split("_")
    
    if parts[0] == "chromeidle":
        service, client, env, rep = "chromeidle", "web", parts[1], "r1"
    elif len(parts) >= 4:
        service, client, env, rep = parts[0], parts[1], parts[2], parts[3]
    else:
        return None
    if env not in ENV_NAME:
        return None
    return {"run": run, "base": base, "service": service, "client": client, "env": env,
            "rep": rep, "observer": "VPN provider" if tunnel else "Local network"}

def read_actions_done(captures, base):
    p = os.path.join(captures, base, f"{base}_meta.txt")
    try:
        for line in open(p):
            if line.startswith("actions done:"):
                v = line.split(":", 1)[1].strip()
                return datetime.fromisoformat(v).timestamp() if v and v != "(none)" else None
    except (OSError, ValueError):
        pass
    return None

def load(results, captures):
    summ = pd.read_csv(os.path.join(results, "summary.csv"))
    dns = pd.read_csv(os.path.join(results, "dns.csv"))
    hel = pd.read_csv(os.path.join(results, "hellos.csv"))
    p = os.path.join(results, "udp.csv")
    udp = pd.read_csv(p) if os.path.exists(p) else None
    runs = [r for r in (parse_run(x) for x in summ["run"]) if r]

    if not runs:
        sys.exit("No runs found in summary.csv")
        
    meta = pd.DataFrame(runs)
    ech = None
    p = os.path.join(results, "ech_capable.csv")

    if os.path.exists(p):
        ech = pd.read_csv(p)
        ech = set(ech.loc[ech["has_ech"].astype(str).str.lower() == "true", "name"].str.lower())
    meta["actions_done"] = [read_actions_done(captures, b) for b in meta["base"]]
    return summ, dns, hel, meta, ech, udp


# per run metrics
def compute(summ, dns, hel, meta, ech, udp=None):
    dns_names = dns.groupby("run")["name"].apply(lambda s: set(s.str.lower())).to_dict()
    hel = hel.copy()
    hel["sni"] = hel["sni"].fillna("").str.lower()
    sni_names = (hel[~hel["sni"].isin(ECH_PUBLIC_NAMES) & (hel["sni"] != "") & (hel["port"] != 853)]
                 .groupby("run")["sni"].apply(set).to_dict())

    # Chrome background traffic removed from web runs
    baseline = {}
    for _, m in meta[meta["service"] == "chromeidle"].iterrows():
        baseline[(m["env"], m["observer"])] = (dns_names.get(m["run"], set()) |
                                               sni_names.get(m["run"], set()))

    s = summ.set_index("run")
    media, lan = {}, {}
    if udp is not None:
        u = udp[udp["port"] != 51820]
        lan_only = u["local_network_only"].astype(str).str.lower() == "true"
        media = u[~lan_only].groupby("run")["dst"].nunique().to_dict()
        lan = u[lan_only].groupby("run")["dst"].nunique().to_dict()
    rows = []

    for _, m in meta.iterrows():
        run = m["run"]
        h = hel[hel["run"] == run]
        d = dns[dns["run"] == run]
        dn, sn = dns_names.get(run, set()), sni_names.get(run, set())

        if m["client"] == "web" and m["service"] != "chromeidle":
            bl = baseline.get((m["env"], m["observer"]), set())
            dn, sn = dn - bl, sn - bl
        client_h = h[h["port"] != 853]
        real = int(client_h["real_ech"].astype(str).str.lower().eq("true").sum())
        capable_plain = (int(client_h["sni"].isin(ech).sum()) if ech is not None else np.nan)
        idle = np.nan

        if pd.notna(m["actions_done"]) and len(h):
            idle = int((h["ts"] > m["actions_done"]).sum())
        resolvers = []

        if len(d):
            resolvers.append("plaintext")
        if s.loc[run, "dot_conns"] > 0:
            resolvers.append("system DoT")
        if s.loc[run, "doh_conns"] > 0:
            resolvers.append("own DoH")
        rows.append({**m.to_dict(),
                     "dns_queries": len(d), "dns_names": len(dn), "sni_names": len(sn),
                     "exposed_names": len(dn | sn), "https_rr": int((d["qtype"] == "HTTPS").sum()),
                     "resolver_path": " + ".join(resolvers) or "none visible",
                     "handshakes": len(client_h), "quic_share": (client_h["transport"].eq("quic").mean()
                                                                 if len(client_h) else np.nan),
                     "real_ech": real, "ech_capable_plain": capable_plain,
                     "ech_rate": (real / (real + capable_plain) if ech is not None and real + capable_plain
                                  else np.nan),
                     "plain_http": int(s.loc[run, "plain_http"]),
                     "media_udp_dsts": (media.get(run, 0) if udp is not None
                                        else int(s.loc[run, "udp_other_dsts"])),
                     "lan_broadcast_dsts": lan.get(run, 0) if udp is not None else np.nan,
                     "vpn_leaks": s.loc[run, "vpn_leak_dsts"] if "vpn_leak_dsts" in s.columns else np.nan,
                     "idle_handshakes": idle,
                     "names_set": dn | sn})
    return pd.DataFrame(rows)


# tables
def row_label(service, client):
    return SERVICE_NAME.get(service, service) + ("" if service == "chromeidle" else f" ({client})")

def ordered_clients(df):
    out = []
    if (df["service"] == "chromeidle").any():
        out.append(("chromeidle", "web"))
    for sv in SERVICE_ORDER + sorted(set(df["service"]) - set(SERVICE_ORDER) - {"chromeidle"}):
        for cl in ("web", "native"):
            if ((df["service"] == sv) & (df["client"] == cl)).any():
                out.append((sv, cl))
    return out

def fmt_num(v):
    v = float(v)
    return f"{v:.0f}" if v.is_integer() else f"{v:.1f}"

def fmt_cell(vals, pct=False):
    vals = [v for v in vals if pd.notna(v)]
    if not vals:
        return "–"
    f = (lambda v: f"{v * 100:.0f}%") if pct else fmt_num
    mean = f(np.mean(vals))
    return mean if len(set(vals)) == 1 else f"{mean} ({', '.join(f(v) for v in vals)})"

def main_table(df):
    local = df[df["observer"] == "Local network"]

    cols = [("dns_names", "Plaintext DNS names", False), ("sni_names", "Hostnames in TLS", False),
            ("https_rr", "ECH-key lookups", False), ("real_ech", "Real ECH", False),
            ("quic_share", "QUIC share", True), ("plain_http", "Plain HTTP", False),
            ("media_udp_dsts", "Raw-IP UDP dests", False), ("lan_broadcast_dsts", "Local broadcasts", False),
            ("idle_handshakes", "Idle handshakes", False)]
    
    rows = []
    for env in sorted(local["env"].unique()):
        for sv, cl in ordered_clients(local[local["env"] == env]):
            g = local[(local["env"] == env) & (local["service"] == sv) & (local["client"] == cl)]
            if g.empty:
                continue
            r = {"Environment": ENV_NAME[env], "Client": row_label(sv, cl), "Runs": len(g),
                 "DNS path": " / ".join(sorted(set(g["resolver_path"])))}
            for c, name, pct in cols:
                r[name] = fmt_cell(g[c].tolist(), pct=pct)
            if env == "E3":
                r["VPN leaks"] = fmt_cell(g["vpn_leaks"].tolist())
            rows.append(r)
    return pd.DataFrame(rows)

def web_vs_native_table(df):
    local = df[(df["observer"] == "Local network") & (df["service"] != "chromeidle")]
    rows = []

    for env in sorted(local["env"].unique()):
        for sv in [s for s in SERVICE_ORDER if s in set(local["service"])]:
            r = {"Environment": ENV_NAME[env], "Service": SERVICE_NAME[sv]}
            for cl in ("web", "native"):
                g = local[(local["env"] == env) & (local["service"] == sv) & (local["client"] == cl)]
                r[f"{cl.capitalize()}: names exposed"] = fmt_cell(g["exposed_names"].tolist()) if len(g) else "–"
                r[f"{cl.capitalize()}: plaintext DNS"] = fmt_cell(g["dns_queries"].tolist()) if len(g) else "–"
                r[f"{cl.capitalize()}: DNS path"] = " / ".join(sorted(set(g["resolver_path"]))) if len(g) else "–"
            if any(v != "–" for k, v in r.items() if k.startswith(("Web", "Native"))):
                rows.append(r)
    return pd.DataFrame(rows)

def ech_table(df):
    if df["ech_capable_plain"].isna().all():
        return None
    
    local = df[(df["observer"] == "Local network")]
    rows = []

    for env in sorted(local["env"].unique()):
        for sv, cl in ordered_clients(local[local["env"] == env]):
            g = local[(local["env"] == env) & (local["service"] == sv) & (local["client"] == cl)]
            real, plain = g["real_ech"].sum(), g["ech_capable_plain"].sum()
            rows.append({"Environment": ENV_NAME[env], "Client": row_label(sv, cl),
                         "Connections that could use ECH": int(real + plain),
                         "Used real ECH": int(real),
                         "ECH use rate": f"{real / (real + plain) * 100:.0f}%" if real + plain else "–"})
    return pd.DataFrame(rows)

def vpn_table(df):
    e3 = df[df["env"] == "E3"]

    if e3.empty:
        return None
    rows = []

    for sv, cl in ordered_clients(e3):
        g = e3[(e3["service"] == sv) & (e3["client"] == cl)]
        loc, vpn = g[g["observer"] == "Local network"], g[g["observer"] == "VPN provider"]
        e1 = df[(df["env"] == "E1") & (df["observer"] == "Local network") &
                (df["service"] == sv) & (df["client"] == cl)]
        
        rows.append({"Client": row_label(sv, cl),
                     "Names seen by local network, no VPN (E1)": fmt_cell(e1["exposed_names"].tolist()),
                     "Names seen by local network, VPN on (E3)": fmt_cell(loc["exposed_names"].tolist()),
                     "Names seen by VPN provider (E3)": fmt_cell(vpn["exposed_names"].tolist()),
                     "Plaintext DNS to VPN resolver": fmt_cell(vpn["dns_queries"].tolist()),
                     "Leaks outside tunnel": fmt_cell(loc["vpn_leaks"].tolist())})
    return pd.DataFrame(rows)

def write_table(t, out, stem):
    if t is None or t.empty:
        return
    t.to_csv(os.path.join(out, f"{stem}.csv"), index=False)


# figures
def save(fig, out, stem):
    fig.savefig(os.path.join(out, f"{stem}.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)

def fig_exposure_heatmap(df, out):
    local = df[df["observer"] == "Local network"]
    envs = [e for e in ("E1", "E2", "E3") if e in set(local["env"])]
    clients = ordered_clients(local)

    panels = [("dns_names", "Names in plaintext DNS"), ("sni_names", "Hostnames in TLS handshakes")]

    mats = []
    for col, _ in panels:
        m = np.full((len(clients), len(envs)), np.nan)
        for i, (sv, cl) in enumerate(clients):
            for j, e in enumerate(envs):
                g = local[(local["service"] == sv) & (local["client"] == cl) & (local["env"] == e)]
                if len(g):
                    m[i, j] = g[col].mean()
        mats.append(m)

    vmax = max(np.nanmax(m) if np.isfinite(m).any() else 1 for m in mats) or 1
    cmap = LinearSegmentedColormap.from_list("blue", ["#f4f8fe"] + BLUE_RAMP)
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 0.32 * len(clients) + 1.5), sharey=True)

    for ax, m, (_, title) in zip(axes, mats, panels):
        cm = cmap.copy()
        cm.set_bad(SURFACE)
        ax.imshow(np.ma.masked_invalid(m), cmap=cm, vmin=0, vmax=vmax, aspect="auto")
        for i in range(m.shape[0]):
            for j in range(m.shape[1]):
                v = m[i, j]
                txt = "–" if np.isnan(v) else fmt_num(v)
                dark = not np.isnan(v) and v / vmax > 0.55
                ax.text(j, i, txt, ha="center", va="center", fontsize=8.5,
                        color="#ffffff" if dark else INK)
                
        ax.set_xticks(range(len(envs)), [ENV_NAME[e].replace(" ", "\n", 1) for e in envs])
        ax.set_yticks(range(len(clients)), [row_label(*c) for c in clients])
        ax.set_title(title, loc="left")

        ax.tick_params(which="both", length=0)
        ax.set_xticks(np.arange(-.5, len(envs)), minor=True)
        ax.set_yticks(np.arange(-.5, len(clients)), minor=True)
        ax.grid(which="minor", color=SURFACE, linewidth=2)

        for sp in ax.spines.values():
            sp.set_visible(False)

    n_runs = sorted(set(local.groupby(["service", "client", "env"]).size()))
    runs_txt = (f"Each cell is the mean of {n_runs[0]} runs. " if len(n_runs) == 1 and n_runs[0] > 1
                else "Each cell is the mean of a condition's runs. ")
    fig.text(0.01, -0.01, runs_txt
             + "Web rows exclude names Chrome contacts on its own (from chromeidle baseline). "
             + ("E3 counts are outside the VPN tunnel. " if "E3" in envs else ""),
             fontsize=7.5, color=INK2)
    fig.tight_layout()
    save(fig, out, "fig1_local_observer_exposure")

STACKS = ["Same stack as Chrome 158", "Different Chromium build (embedded)", "Non-Chromium stack"]

def label_stacks(hel):
    hel = hel[hel["port"] != 853].copy()
    hel["meta"] = hel["run"].map(parse_run)
    hel = hel[hel["meta"].notna()]
    hel["service"] = hel["meta"].map(lambda m: m["service"])
    hel["client"] = hel["meta"].map(lambda m: m["client"])

    chrome_fps = set(hel.loc[hel["client"] == "web", "fingerprint"]) # every web client is Chrome 158

    def family(r):
        if r["fingerprint"] in chrome_fps:
            return "Same stack as Chrome 158"
        if str(r["has_ech_ext"]).lower() == "true":
            return "Different Chromium build (embedded)"
        return "Non-Chromium stack"

    hel["family"] = hel.apply(family, axis=1) if len(hel) else []
    return hel


def fig_tls_stacks(df, hel, out):
    fams = STACKS
    nat = label_stacks(hel)
    nat = nat[nat["client"] == "native"]

    if nat.empty:
        return
    
    clients = [c for c in ordered_clients(nat)]
    shares, counts = [], []

    for sv, cl in clients:
        g = nat[(nat["service"] == sv) & (nat["client"] == cl)]
        counts.append(len(g))
        shares.append([(g["family"] == f).mean() for f in fams])

    shares = np.array(shares)
    fig, ax = plt.subplots(figsize=(7.0, 0.42 * len(clients) + 1.4))
    y = np.arange(len(clients))[::-1]
    left = np.zeros(len(clients))

    stack_colors = {"Same stack as Chrome 158": "#8f8f8f",
                    "Different Chromium build (embedded)": "#156082",
                    "Non-Chromium stack": "#e97132"}
    label_ink = {"#156082": "#ffffff", "#e97132": INK, "#8f8f8f": "#ffffff"}

    for k, f in enumerate(fams):
        w = shares[:, k]
        c = stack_colors[f]
        ax.barh(y, w, left=left, color=c, height=0.6, edgecolor=SURFACE, linewidth=2, label=f)
        for yi, l, wi in zip(y, left, w):
            if wi >= 0.08:
                ax.text(l + wi / 2, yi, f"{wi * 100:.0f}%", ha="center", va="center", fontsize=8,
                        color=label_ink[c])
        left += w

    ax.set_yticks(y, [f"{SERVICE_NAME.get(sv, sv)}  (n={n})" for (sv, _), n in zip(clients, counts)])
    ax.set_xlim(0, 1)
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v * 100:.0f}%"))
    ax.tick_params(length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)

    for sp in ax.spines.values():
        sp.set_visible(False)

    hl = [(h, l) for h, l, sh in zip(*ax.get_legend_handles_labels(), shares.sum(axis=0)) if sh > 0]
    fig.legend(*zip(*hl), ncol=3, loc="lower left", bbox_to_anchor=(0.01, -0.02),
               frameon=False, fontsize=8, handlelength=1.2)
    
    note = ("No native handshake matched Chrome 158's own stack. " if shares[:, 0].sum() == 0 else "")
    fig.text(0.01, -0.07, note + "n = handshakes across all runs.", fontsize=7.5, color=INK2)
    
    fig.tight_layout(rect=(0, 0.06, 1, 1))

    save(fig, out, "fig2_native_tls_stacks")


def fig_vpn_trust(df, out):
    e3 = df[df["env"] == "E3"]

    if e3.empty:
        return
    
    clients = ordered_clients(e3)
    series = [("Local network, no VPN (E1)", "E1", "Local network", "o"),
              ("Local network, VPN on (E3)", "E3", "Local network", "s"),
              ("VPN provider (E3)", "E3", "VPN provider", "D")]
    
    vals = np.full((len(clients), 3), np.nan)
    for i, (sv, cl) in enumerate(clients):
        for k, (_, env, obs, _) in enumerate(series):
            g = df[(df["service"] == sv) & (df["client"] == cl) & (df["env"] == env) & (df["observer"] == obs)]
            if len(g):
                vals[i, k] = g["exposed_names"].mean()

    fig, ax = plt.subplots(figsize=(7.0, 0.36 * len(clients) + 1.5))
    y = np.arange(len(clients))[::-1]
    
    for yi, row in zip(y, vals):
        fin = row[np.isfinite(row)]
        if len(fin):
            ax.plot([fin.min(), fin.max()], [yi, yi], color=GRID, linewidth=2, zorder=1)
    for k, (name, _, _, mk) in enumerate(series):
        ax.scatter(vals[:, k], y, s={0: 150, 1: 70, 2: 55}[k], marker=mk, color=SERIES[k], label=name,
                   edgecolor=SURFACE, linewidth=1.5, zorder=3 + k)
        
    ax.set_yticks(y, [row_label(*c) for c in clients])
    ax.set_xlim(left=-1)
    ax.tick_params(length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)

    for sp in ax.spines.values():
        sp.set_visible(False)

    ax.set_xlabel("Distinct names readable (DNS + TLS), mean per run")
    fig.legend(*ax.get_legend_handles_labels(), ncol=3, loc="lower left", bbox_to_anchor=(0.01, -0.01),
               frameon=False, fontsize=8, handletextpad=0.3)
    fig.tight_layout(rect=(0, 0.06, 1, 1))

    save(fig, out, "fig3_vpn_visibility")



# main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--out", default="analysis")
    a = ap.parse_args()

    figs, tabs, res = (os.path.join(a.out, d) for d in ("figures", "tables", "results"))
    for d in (figs, tabs, res):
        os.makedirs(d, exist_ok=True)
    summ, dns, hel, meta, ech, udp = load(a.results, a.captures)
    df = compute(summ, dns, hel, meta, ech, udp)

    # results
    df.drop(columns=["names_set"]).to_csv(os.path.join(res, "per_run_metrics.csv"), index=False)
    with open(os.path.join(res, "exposed_names.md"), "w") as f:
        for _, r in df.sort_values(["env", "service", "client", "rep", "observer"]).iterrows():
            f.write(f"### {r['run']} ({r['observer']})\n{', '.join(sorted(r['names_set'])) or '(none)'}\n\n")

    # tables
    write_table(main_table(df), tabs, "table1_by_client")
    write_table(web_vs_native_table(df), tabs, "table2_web_vs_native")
    write_table(ech_table(df), tabs, "table3_ech")
    write_table(vpn_table(df), tabs, "table4_vpn")

    # figures
    fig_exposure_heatmap(df, figs)
    fig_tls_stacks(df, hel, figs)
    fig_vpn_trust(df, figs)

    if ech is None:
        print("Note: results/ech_capable.csv not found.")
    print(f"Wrote to {a.out}/:")
    for root, _, files in sorted(os.walk(a.out)):
        for fn in sorted(files):
            print("  ", os.path.relpath(os.path.join(root, fn), a.out))


if __name__ == "__main__":
    main()