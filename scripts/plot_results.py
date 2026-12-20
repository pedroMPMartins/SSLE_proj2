#!/usr/bin/env python3
"""SSLE Project 2: figures and derived CSVs of the evaluation (TODO sections 5 and 9).

Reads the CSV files written by run_bft_benchmark.sh, run_mtd_benchmark.sh,
run_scalability_benchmark.sh, run_diversity_benchmark.sh and (on the Incus VM)
run_diversity_incus_benchmark.sh from <results>/csv, derives

  csv/mtd_staleness.csv        probability that an address found by reconnaissance at time t
                               still reaches the gateway at t + age (from the rotation logs)
  csv/mtd_rotation_impact.csv  legitimate readings by time since the last rotation

(csv/mtd_decoy.csv, from run_mtd_benchmark.sh, is plotted as figures/mtd_decoy.)

and writes every figure as PDF (for the LaTeX report) and PNG (preview) to <results>/figures.
A figure whose input CSV is missing is skipped with a warning, so each benchmark can be run
on its own.

Usage: scripts/plot_results.py [--results DIR]
"""
import argparse
import csv
import datetime
import os
import re
import statistics
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Reference palette (light mode: the figures are printed). Categorical slots in fixed order;
# status steps for outcome classes, ordered so that green and red are never adjacent, with
# hatching as the second encoding for the two "bad" classes.
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600"]
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e6e6e6"
OUTCOMES = [  # (key, label, color, hatch)
    ("correct", "correct", "#0aac23", ""),
    ("failed", "failed (no f + 1 matching replies)", "#fbb315", ""),
    ("skipped", "not attempted (replica set stalled)", "#c8c8c8", "///"),
    ("wrong", "wrong result accepted", "#dc3c3d", "xx"),
]

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.edgecolor": GRID,
    "axes.labelcolor": TEXT,
    "axes.titlesize": 10,
    "axes.titleweight": "bold",
    "axes.titlecolor": TEXT,
    "axes.grid": True,
    "axes.axisbelow": True,
    "grid.color": GRID,
    "grid.linewidth": 0.6,
    "grid.linestyle": "-",
    "xtick.color": TEXT_2,
    "ytick.color": TEXT_2,
    "xtick.labelcolor": TEXT_2,
    "ytick.labelcolor": TEXT_2,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "legend.frameon": False,
    "legend.fontsize": 8,
    "lines.linewidth": 1.6,
    "lines.markersize": 5.5,
    "savefig.bbox": "tight",
    "savefig.dpi": 200,
})


def warn(msg):
    print(f"[WARNING] {msg}")


def read_csv(path):
    if not os.path.exists(path):
        return None
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def num(v, default=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def save(fig, figdir, name):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(figdir, f"{name}.{ext}"))
    plt.close(fig)
    print(f"[SUCCESS] figures/{name}.pdf")


def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print(f"[SUCCESS] csv/{os.path.basename(path)}")


def mean_sd(values):
    if not values:
        return 0.0, 0.0
    return statistics.mean(values), (statistics.stdev(values) if len(values) > 1 else 0.0)


# ---------------------------------------------------------------------------
# BFT
# ---------------------------------------------------------------------------

def bft_effectiveness(csvdir, figdir):
    rows = read_csv(os.path.join(csvdir, "bft_effectiveness.csv"))
    if not rows:
        return warn("bft_effectiveness.csv missing: skipping the BFT effectiveness figures")

    labels = {
        "no_fault": "no fault",
        "1_tamper": "1 tamper",
        "1_silent_primary": "1 silent (primary)",
        "1_equivocate_primary": "1 equivocating primary",
        "1_forge": "1 forging replica",
        "2_tamper": "2 tamper",
        "1_tamper_1_silent": "1 tamper + 1 silent",
        "2_silent": "2 silent",
    }
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.8), sharey=True, gridspec_kw={"wspace": 0.12})
    names = [r["scenario"] for r in rows][::-1]
    by = {r["scenario"]: r for r in rows}
    for ax, op, title in ((axes[0], "writes", "Writes"), (axes[1], "reads", "Snapshot reads")):
        for i, name in enumerate(names):
            r = by[name]
            total = sum(num(r[f"{op}_{k}"]) for k, *_ in OUTCOMES)
            left = 0.0
            for key, _, color, hatch in OUTCOMES:
                frac = num(r[f"{op}_{key}"]) / total if total else 0
                if frac > 0:
                    ax.barh(i, frac, left=left, height=0.62, color=color, hatch=hatch,
                            edgecolor="white", linewidth=1.2)
                left += frac
        ax.set_xlim(0, 1)
        ax.set_xlabel(f"fraction of {op}")
        ax.set_title(title, loc="left")
        ax.grid(axis="y", visible=False)
        ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
        ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
        ax.get_xticklabels()[0].set_horizontalalignment("left")
        ax.get_xticklabels()[-1].set_horizontalalignment("right")
    axes[0].set_yticks(range(len(names)))
    axes[0].set_yticklabels([labels.get(n, n) + ("" if by[n]["within_threshold"] == "yes" else "  (> f)") for n in names],
                            color=TEXT)
    # separator between "within f" and "beyond f" scenarios
    beyond = sum(1 for n in names if by[n]["within_threshold"] != "yes")
    for ax in axes:
        ax.axhline(beyond - 0.5, color=TEXT_2, linewidth=0.8)
    handles = [matplotlib.patches.Patch(facecolor=c, hatch=h, edgecolor="white", label=l) for _, l, c, h in OUTCOMES]
    fig.legend(handles=handles, loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.06))
    n_w = int(num(rows[0]["writes_correct"]) + num(rows[0]["writes_wrong"]) + num(rows[0]["writes_failed"]) + num(rows[0]["writes_skipped"]))
    fig.suptitle(f"BFT storage, n = 4 (f = 1): outcome of {n_w} sequential writes per scenario",
                 x=0.02, y=1.03, ha="left", fontsize=10, fontweight="bold", color=TEXT)
    save(fig, figdir, "bft_effectiveness")

    # Per-write timeline of the scenarios beyond the threshold
    raw = os.path.join(csvdir, "raw")
    beyond_names = [r["scenario"] for r in rows if r["within_threshold"] != "yes"]
    series = []
    for name in beyond_names:
        ops = read_csv(os.path.join(raw, f"bft_effectiveness_{name}.csv"))
        if ops:
            series.append((name, [o for o in ops if o["op"] == "write"]))
    if not series:
        return
    fig, ax = plt.subplots(figsize=(9.2, 0.55 * len(series) + 1.2))
    color = {k: c for k, _, c, _ in OUTCOMES}
    for i, (name, ops) in enumerate(series[::-1]):
        for key, label, c, hatch in OUTCOMES:
            xs = [int(o["index"]) for o in ops if o["outcome"] == key]
            if xs:
                ax.broken_barh([(x - 0.5, 1) for x in xs], (i - 0.3, 0.6), facecolors=color[key], hatch=hatch, edgecolor="none")
    ax.set_yticks(range(len(series)))
    ax.set_yticklabels([labels.get(n, n) for n, _ in series[::-1]], color=TEXT)
    ax.set_xlabel("write number")
    ax.set_xlim(0.5, max(int(o["index"]) for _, ops in series for o in ops) + 0.5)
    ax.grid(axis="y", visible=False)
    ax.set_title("More than f faulty replicas: outcome of every write (log window = 100 requests)", loc="left")
    handles = [matplotlib.patches.Patch(facecolor=c, hatch=h, edgecolor="white", label=l) for _, l, c, h in OUTCOMES]
    ax.legend(handles=handles, loc="upper center", ncol=4, bbox_to_anchor=(0.5, -0.32))
    save(fig, figdir, "bft_effectiveness_timeline")


def bft_scalability(csvdir, figdir):
    all_rows = read_csv(os.path.join(csvdir, "bft_scalability.csv"))
    if not all_rows:
        return warn("bft_scalability.csv missing: skipping the BFT scalability figures")
    # Main curves: databases on tmpfs; the disk-backed point is drawn separately.
    rows = [r for r in all_rows if r.get("storage", "tmpfs") != "disk"]
    disk = [r for r in all_rows if r.get("storage") == "disk"]
    ns = sorted({int(r["n"]) for r in rows})
    concs = sorted({int(r["concurrency"]) for r in rows})
    agg = defaultdict(lambda: defaultdict(list))
    for r in rows:
        key = (int(r["n"]), int(r["concurrency"]))
        for col in ("throughput_rps", "latency_p50_ms", "latency_p95_ms", "messages_per_request", "messages_model"):
            agg[key][col].append(num(r[col]))

    # Throughput and latency, one panel each (never two scales on one axis)
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.4), gridspec_kw={"wspace": 0.28})
    for j, c in enumerate(concs[:len(SERIES)]):
        th = [mean_sd(agg[(n, c)]["throughput_rps"]) for n in ns]
        axes[0].errorbar(ns, [m for m, _ in th], yerr=[s for _, s in th], color=SERIES[j], marker="o", capsize=3,
                         label=f"{c} concurrent client{'s' if c > 1 else ''}")
        p50 = [mean_sd(agg[(n, c)]["latency_p50_ms"])[0] for n in ns]
        p95 = [mean_sd(agg[(n, c)]["latency_p95_ms"])[0] for n in ns]
        axes[1].plot(ns, p50, color=SERIES[j], marker="o", label=f"{c} client{'s' if c > 1 else ''}, p50")
        axes[1].plot(ns, p95, color=SERIES[j], marker="^", linestyle=(0, (4, 2)), linewidth=1.2,
                     label=f"{c} client{'s' if c > 1 else ''}, p95")
    disk_concs = sorted({int(r["concurrency"]) for r in disk})
    for c in disk_concs:
        j = concs.index(c) if c in concs else 0
        vals = [num(r["throughput_rps"]) for r in disk if int(r["concurrency"]) == c]
        m, sd = mean_sd(vals)
        axes[0].errorbar([int(disk[0]["n"])], [m], yerr=[sd], color=SERIES[j], marker="o", markerfacecolor="white",
                         markeredgewidth=1.6, markersize=7, linestyle="none", capsize=3,
                         label=f"{c} client{'s' if c > 1 else ''}, databases on disk")
    for ax in axes:
        ax.set_xticks(ns)
        ax.set_xticklabels([f"n = {n}\n(f = {(n - 1) // 3})" for n in ns])
        ax.set_ylim(bottom=0)
    axes[0].set_ylabel("committed writes per second")
    axes[0].set_title("Throughput", loc="left")
    axes[1].set_ylabel("write latency (ms)")
    axes[1].set_title("Latency", loc="left")
    axes[0].legend(loc="upper right", fontsize=7)
    axes[1].legend(loc="upper left", ncol=1 if len(concs) < 3 else 2, fontsize=7)
    fig.text(0.01, -0.04, "Filled markers: replica databases on tmpfs (RAM); hollow: on the host's disk. "
             "All replicas share one host. Error bars: standard deviation over repetitions.",
             fontsize=7, color=TEXT_2)
    save(fig, figdir, "bft_scalability")

    # Messages per committed request vs the normal-case model 2n(n - 1)
    fig, ax = plt.subplots(figsize=(4.8, 3.4))
    measured = [mean_sd([v for c in concs for v in agg[(n, c)]["messages_per_request"]])[0] for n in ns]
    nn = list(range(min(ns), max(ns) + 1))
    ax.plot(nn, [2 * n * (n - 1) for n in nn], color=TEXT_2, linewidth=1.2, label="model 2n(n - 1)")
    ax.plot(ns, measured, color=SERIES[0], marker="o", linestyle="none", markersize=7, label="measured (incl. checkpoints)")
    for n, m in zip(ns, measured):
        ax.annotate(f"{m:.1f}", (n, m), textcoords="offset points", xytext=(6, -10), color=TEXT, fontsize=8)
    ax.set_xticks(ns)
    ax.set_xlabel("replicas n")
    ax.set_ylabel("protocol messages per committed write")
    ax.set_title("Message cost grows as O(n\u00b2)", loc="left")
    ax.set_ylim(bottom=0)
    ax.legend(loc="upper left")
    save(fig, figdir, "bft_messages")

    # Latency distribution per n (one concurrency level), from the per-request files
    raw = os.path.join(csvdir, "raw")
    c_ref = concs[len(concs) // 2]
    fig, ax = plt.subplots(figsize=(4.8, 3.4))
    plotted = 0
    for j, n in enumerate(ns[:len(SERIES)]):
        lat = []
        for rep in range(1, 10):
            ops = read_csv(os.path.join(raw, f"bft_load_n{n}_c{c_ref}_r{rep}.csv"))
            if ops is None:
                break
            lat += [num(o["latency_ms"]) for o in ops if o["ok"] == "true"]
        if not lat:
            continue
        lat.sort()
        ax.plot(lat, [(i + 1) / len(lat) for i in range(len(lat))], color=SERIES[j], label=f"n = {n}")
        plotted += 1
    if plotted:
        ax.set_xscale("log")
        ax.set_xlabel("write latency (ms, log scale)")
        ax.set_ylabel("fraction of writes")
        ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
        ax.set_title(f"Latency distribution, {c_ref} concurrent clients", loc="left")
        ax.legend(loc="lower right")
        save(fig, figdir, "bft_latency_cdf")
    else:
        plt.close(fig)


def storage_baseline(csvdir, figdir):
    rows = read_csv(os.path.join(csvdir, "storage_baseline.csv"))
    if not rows:
        return warn("storage_baseline.csv missing: skipping the storage baseline figure")
    names = {"single": "single-node storage (Project 1)", "bft_n4": "BFT storage, n = 4"}
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.3), gridspec_kw={"wspace": 0.28})
    for j, backend in enumerate(["single", "bft_n4"]):
        rs = [r for r in rows if r["backend"] == backend]
        if not rs:
            continue
        cs = [int(r["concurrency"]) for r in rs]
        axes[0].plot(cs, [num(r["throughput_rps"]) for r in rs], color=SERIES[j], marker="o", label=names[backend])
        axes[1].plot(cs, [num(r["failed"]) / max(num(r["requests"]), 1) for r in rs], color=SERIES[j], marker="o",
                     label=names[backend])
    axes[0].set_ylabel("committed writes per second")
    axes[0].set_title("Write throughput", loc="left")
    axes[1].set_ylabel("failed writes")
    axes[1].yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    axes[1].set_title("Writes rejected (SQLITE_BUSY in the single node)", loc="left")
    for ax in axes:
        ax.set_xlabel("concurrent clients")
        ax.set_xscale("log")
        ax.set_xticks(sorted({int(r["concurrency"]) for r in rows}))
        ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
        ax.set_ylim(bottom=0)
    axes[0].legend(loc="best")
    save(fig, figdir, "storage_baseline")


# ---------------------------------------------------------------------------
# MTD
# ---------------------------------------------------------------------------

def parse_ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()


def kv(line):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line))


def endpoint_lifetimes(events_path, run_end):
    """Serving intervals of every endpoint: active from its rotation until the next one,
    reachable until its MTD_RETIRED event (or the end of the run)."""
    active_from, deactivated, retired = {}, {}, {}
    rotations = []
    for line in open(events_path):
        f = kv(line)
        if "ts" not in f:
            continue
        t = parse_ts(f["ts"])
        if line.startswith("MTD_ROTATION "):
            new, old = f.get("new"), f.get("old")
            active_from[new] = t
            if old and old != "none":
                deactivated[old] = t
            if f.get("trigger") != "initial":
                rotations.append(t)
        elif line.startswith("MTD_RETIRED "):
            retired[f.get("url")] = t
    eps = []
    for ep, start in active_from.items():
        eps.append((ep, start, deactivated.get(ep, run_end), retired.get(ep, run_end)))
    eps.sort(key=lambda e: e[1])
    return eps, sorted(rotations)


def mtd_staleness(csvdir, runs):
    """P(an address found at time t still serves at t + age), over scan times t in the run."""
    out = []
    raw = os.path.join(csvdir, "raw")
    for r in runs:
        T = int(num(r["interval_s"]))
        name = "static" if T == 0 else f"T{T}"
        path = os.path.join(raw, f"mtd_events_{name}.log")
        if not os.path.exists(path):
            continue
        first = None
        for line in open(path):
            m = re.search(r" ts=(\S+)", line)
            if m:
                first = parse_ts(m.group(1))
                break
        if first is None:
            continue
        run_end = first + num(r["duration_s"])
        eps, _ = endpoint_lifetimes(path, run_end)
        max_age = int(min(num(r["duration_s"]) * 0.6, 300))
        for age in range(0, max_age + 1, 1 if max_age <= 60 else 2):
            hits = total = 0
            t = first
            while t + age <= run_end:
                cur = [e for e in eps if e[1] <= t < e[2]]
                if cur:
                    total += 1
                    hits += 1 if cur[-1][3] >= t + age else 0
                t += 0.5
            if total:
                out.append((T, age, round(hits / total, 4), total))
    return out


def mtd_figures(csvdir, figdir):
    runs = read_csv(os.path.join(csvdir, "mtd_runs.csv"))
    attack = read_csv(os.path.join(csvdir, "mtd_attack.csv"))
    if not runs or not attack:
        return warn("mtd_runs.csv or mtd_attack.csv missing: skipping the MTD figures")
    intervals = sorted({int(num(r["interval_s"])) for r in runs})
    moving = [T for T in intervals if T > 0]
    xlab = ["static\n(no MTD)" if T == 0 else f"{T} s" for T in intervals]

    # Attack success (reach rate) per attacker and interval
    attackers = [("one_shot", "scans once"), ("rescan_60s", "re-scans every 60 s"), ("rescan_15s", "re-scans every 15 s")]
    fig, ax = plt.subplots(figsize=(6.2, 3.4))
    width = 0.26
    for j, (key, label) in enumerate(attackers):
        vals = []
        for T in intervals:
            a = [x for x in attack if int(num(x["interval_s"])) == T and x["attacker"] == key]
            vals.append(num(a[0]["reach_rate"]) if a else 0)
        xs = [i + (j - 1) * width for i in range(len(intervals))]
        ax.bar(xs, vals, width=width - 0.03, color=SERIES[j], label=f"attacker {label}")
    ax.set_xticks(range(len(intervals)))
    ax.set_xticklabels(xlab)
    ax.set_xlabel("proactive rotation interval T (jitter T/3)")
    ax.set_ylabel("attack requests reaching the gateway")
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_ylim(0, 1.05)
    ax.grid(axis="x", visible=False)
    ax.set_title("Attack success (reach rate) with and without MTD", loc="left")
    ax.legend(loc="upper center", ncol=3, bbox_to_anchor=(0.5, -0.24))
    save(fig, figdir, "mtd_attack_reach")

    # Staleness of reconnaissance over time
    stale = mtd_staleness(csvdir, runs)
    write_csv(os.path.join(csvdir, "mtd_staleness.csv"), ["interval_s", "age_s", "p_still_reachable", "scan_times"], stale)
    if stale:
        fig, ax = plt.subplots(figsize=(6.2, 3.4))
        for j, T in enumerate(moving[:len(SERIES)]):
            pts = [(a, p) for t, a, p, _ in stale if t == T]
            if pts:
                ax.plot([a for a, _ in pts], [p for _, p in pts], color=SERIES[j], label=f"T = {T} s")
        if any(t == 0 for t, *_ in stale):
            pts = [(a, p) for t, a, p, _ in stale if t == 0]
            ax.plot([a for a, _ in pts], [p for _, p in pts], color=TEXT_2, linewidth=1.2, label="static (no MTD)")
        ax.set_xlabel("time since the reconnaissance scan (s)")
        ax.set_ylabel("P(found address still reaches the gateway)")
        ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
        ax.set_ylim(0, 1.05)
        ax.set_xlim(left=0)
        ax.set_title("Reconnaissance goes stale (from the rotation logs)", loc="left")
        ax.legend(loc="upper right")
        save(fig, figdir, "mtd_staleness")

    # One-shot attacker timeline, per second, for each interval (empirical cross-check)
    raw = os.path.join(csvdir, "raw")
    fig, ax = plt.subplots(figsize=(6.2, 3.0))
    for j, T in enumerate(moving[:len(SERIES)]):
        tl = read_csv(os.path.join(raw, f"mtd_attack_T{T}_one_shot.csv"))
        if not tl:
            continue
        frac = [num(t["answered"]) / max(num(t["answered"]) + num(t["conn_errors"]) + num(t.get("decoy_answers", 0)), 1) for t in tl]
        ax.step([int(t["t_s"]) for t in tl], frac, where="post", color=SERIES[j], label=f"T = {T} s")
    ax.set_xlabel("seconds since the scan")
    ax.set_ylabel("requests reaching the gateway")
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_ylim(-0.03, 1.05)
    ax.set_title("One-shot attacker: its target disappears after a rotation", loc="left")
    ax.legend(loc="upper right")
    save(fig, figdir, "mtd_one_shot_timeline")

    # Cost for legitimate sensors and rotation time
    fig, axes = plt.subplots(1, 3, figsize=(9.6, 3.1), gridspec_kw={"wspace": 0.42})
    by_t = {int(num(r["interval_s"])): r for r in runs}
    xs = range(len(intervals))
    axes[0].bar(xs, [num(by_t[T]["rotations"]) * 3600 / max(num(by_t[T]["duration_s"]), 1) for T in intervals],
                color=SERIES[0], width=0.6)
    axes[0].set_ylabel("rotations per hour")
    axes[0].set_title("Rotation rate", loc="left")
    loss = [num(by_t[T]["loss_rate"]) for T in intervals]
    retry = [num(by_t[T]["retry_rate"]) for T in intervals]
    axes[1].bar([x - 0.18 for x in xs], loss, width=0.34, color=SERIES[1], label="lost")
    axes[1].bar([x + 0.18 for x in xs], retry, width=0.34, color=SERIES[0], label="retried")
    top = max(loss + retry + [0.01])
    for x, T in zip(xs, intervals):
        axes[1].annotate(f"{int(num(by_t[T]['lost']))} / {int(num(by_t[T]['retried']))}\nof {int(num(by_t[T]['readings']))}",
                         (x, max(num(by_t[T]["loss_rate"]), num(by_t[T]["retry_rate"]))), textcoords="offset points",
                         xytext=(0, 3), ha="center", fontsize=6.5, color=TEXT)
    axes[1].set_ylim(0, top * 1.35)
    axes[1].yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=1))
    axes[1].set_ylabel("legitimate readings")
    axes[1].set_title("Readings lost / retried", loc="left")
    axes[1].legend(loc="upper right")
    axes[2].plot(xs, [num(by_t[T]["latency_p50_ms"]) for T in intervals], color=SERIES[0], marker="o", label="p50")
    axes[2].plot(xs, [num(by_t[T]["latency_p99_ms"]) for T in intervals], color=SERIES[1], marker="o", label="p99")
    axes[2].plot(xs, [num(by_t[T]["latency_max_ms"]) for T in intervals], color=SERIES[2], marker="o", label="max")
    axes[2].set_ylabel("reading latency (ms)")
    axes[2].set_title("Legitimate latency", loc="left")
    axes[2].legend(loc="upper right")
    for ax in axes:
        ax.set_xticks(list(xs))
        ax.set_xticklabels(xlab, fontsize=7)
        if ax is not axes[1]:
            ax.set_ylim(bottom=0)
        ax.grid(axis="x", visible=False)
    save(fig, figdir, "mtd_cost")

    # Latency around rotations
    impact = []
    for T in moving:
        rows = read_csv(os.path.join(raw, f"mtd_client_T{T}.csv"))
        path = os.path.join(raw, f"mtd_events_T{T}.log")
        if not rows or not os.path.exists(path):
            continue
        _, rots = endpoint_lifetimes(path, float("inf"))
        bins = defaultdict(list)
        for r in rows:
            t = num(r["start_unix_ms"]) / 1000
            before = [x for x in rots if x <= t]
            if not before:
                continue
            b = int(t - before[-1])
            if b < 30:
                bins[b].append(r)
        for b in sorted(bins):
            rs = bins[b]
            lat = sorted(num(r["latency_ms"]) for r in rs if r["accepted"] == "true")
            impact.append((T, b, len(rs), round(statistics.mean(lat), 3) if lat else "",
                           round(lat[max(0, int(len(lat) * 0.95) - 1)], 3) if lat else "",
                           sum(1 for r in rs if r["accepted"] != "true"), sum(1 for r in rs if r["retried"] == "true")))
    write_csv(os.path.join(csvdir, "mtd_rotation_impact.csv"),
              ["interval_s", "seconds_since_rotation", "readings", "latency_mean_ms", "latency_p95_ms", "lost", "retried"], impact)
    if impact:
        fig, ax = plt.subplots(figsize=(6.2, 3.2))
        for j, T in enumerate(moving[:len(SERIES)]):
            pts = [(b, p) for t, b, _, _, p, _, _ in impact if t == T and p != ""]
            if pts:
                ax.plot([b for b, _ in pts], [p for _, p in pts], color=SERIES[j], marker="o", markersize=4, label=f"T = {T} s")
        ax.axvspan(0, 10, color=GRID, alpha=0.6, linewidth=0)
        ax.axvspan(10, 15, color=GRID, alpha=0.3, linewidth=0)
        ax.text(5, 1.5, "old endpoint still serves", ha="center", fontsize=7, color=TEXT_2)
        ax.text(12.5, 1.5, "drain", ha="center", fontsize=7, color=TEXT_2)
        ax.set_xlabel("seconds since the last rotation")
        ax.set_ylabel("p95 reading latency (ms)")
        ax.set_ylim(bottom=0)
        ax.set_title("Legitimate latency around a rotation", loc="left")
        ax.legend(loc="upper center", ncol=4, bbox_to_anchor=(0.5, -0.2))
        save(fig, figdir, "mtd_rotation_impact")


def registry_load(csvdir, figdir):
    rows = read_csv(os.path.join(csvdir, "mtd_registry_load.csv"))
    if not rows:
        return warn("mtd_registry_load.csv missing: skipping the registry load figure")
    services = sorted({int(r["services"]) for r in rows})
    fig, axes = plt.subplots(1, 3, figsize=(9.6, 3.2), gridspec_kw={"wspace": 0.4})
    for j, s in enumerate(services[:len(SERIES)]):
        rs = sorted([r for r in rows if int(r["services"]) == s], key=lambda r: int(r["clients"]))
        cs = [int(r["clients"]) for r in rs]
        lab = f"{s} rotating service{'s' if s > 1 else ''}"
        axes[0].plot(cs, [num(r["achieved_lookup_rps"]) + num(r["achieved_write_rps"]) for r in rs],
                     color=SERIES[j], marker="o", label=lab)
        axes[1].plot(cs, [num(r["lookup_p99_ms"]) for r in rs], color=SERIES[j], marker="o", label=lab)
        axes[2].plot(cs, [num(r["registry_cpu_percent"]) for r in rs], color=SERIES[j], marker="o", label=lab)
    cs_all = sorted({int(r["clients"]) for r in rows})
    ttl = num(rows[0]["ttl_s"], 8)
    axes[0].plot(cs_all, [c / ttl for c in cs_all], color=TEXT_2, linewidth=1.0, label=f"model C / TTL (TTL = {ttl:g} s)")
    axes[0].set_ylabel("registry requests per second")
    axes[0].set_title("Load", loc="left")
    axes[1].set_ylabel("lookup latency p99 (ms)")
    axes[1].set_title("Lookup latency", loc="left")
    axes[2].set_ylabel("registry CPU (% of one core)")
    axes[2].set_title("Registry CPU", loc="left")
    for ax in axes:
        ax.set_xscale("log")
        ax.set_xlabel("sensors C")
        ax.set_ylim(bottom=0)
    axes[0].set_yscale("log")
    axes[0].set_ylim(bottom=0.5)
    axes[0].legend(loc="lower right", fontsize=7)
    save(fig, figdir, "mtd_registry_load")


# ---------------------------------------------------------------------------
# Build diversification (TODO section 9, docs/design_mtd.md section 13)
# ---------------------------------------------------------------------------

# Colors follow the build kind in every diversification figure (fixed slots, never cycled)
KIND_ORDER = ["baseline", "native", "garble"]
KIND_COLOR = {"baseline": SERIES[0], "native": SERIES[1], "garble": SERIES[2]}
KIND_LABEL = {"baseline": "ordinary build", "native": "Go-native variant", "garble": "garble variant"}


def pair_label(key):
    a, _, b = key.partition("-")
    names = {"baseline": "ordinary", "native": "Go-native", "garble": "garble"}
    return f"{names.get(a, a)}\nvs {names.get(b, b)}"


def diversity_gadgets(csvdir, figdir):
    rows = read_csv(os.path.join(csvdir, "diversity_pairs.csv"))
    if not rows:
        return warn("diversity_pairs.csv missing: skipping the gadget survival figure")
    groups = defaultdict(lambda: {"same": [], "any": []})
    for r in rows:
        ka, kb = sorted([r["kind_a"], r["kind_b"]], key=lambda k: KIND_ORDER.index(k) if k in KIND_ORDER else 9)
        g = groups[f"{ka}-{kb}"]
        g["same"].append(num(r["same_address_rate"]))
        g["any"].append(num(r["anywhere_rate"]))
    order = [f"{a}-{b}" for i, a in enumerate(KIND_ORDER) for b in KIND_ORDER[i:] if f"{a}-{b}" in groups]
    fig, ax = plt.subplots(figsize=(7.2, 3.3))
    width = 0.36
    xs = range(len(order))
    for j, (key, lab) in enumerate([("same", "same bytes at the same address (exploit keeps working)"),
                                    ("any", "same bytes anywhere (code reusable once addresses leak)")]):
        vals = [statistics.mean(groups[k][key]) for k in order]
        pos = [x + (j - 0.5) * (width + 0.04) for x in xs]
        bars = ax.bar(pos, vals, width=width, color=SERIES[j], label=lab, edgecolor="white", linewidth=1)
        for b, v in zip(bars, vals):
            text = "<0.1%" if 0 < v < 0.001 else f"{100 * v:.3g}%"
            ax.annotate(text, (b.get_x() + b.get_width() / 2, v), xytext=(0, 2),
                        textcoords="offset points", ha="center", va="bottom", fontsize=7, color=TEXT)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([pair_label(k) + f"\n({len(groups[k]['same'])} pair{'s' if len(groups[k]['same']) > 1 else ''})" for k in order], fontsize=7.5)
    ax.set_ylim(0, 1.12)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_ylabel("ROP gadgets of the first build surviving")
    ax.set_title("Gadget survival between ingestion builds (8-byte gadgets ending in ret)", loc="left")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.32), ncol=1)
    save(fig, figdir, "diversity_gadgets")


def strip(ax, groups, labels, colors, cold_first=False):
    """One dot per measurement and a horizontal median bar per group. With cold_first, the
    first measurement of each group (a build with a cold cache) is drawn hollow, labeled, and
    left out of the median when the group has warm measurements."""
    for i, (vals, color) in enumerate(zip(groups, colors)):
        if not vals:
            continue
        if cold_first:
            ax.scatter([i], vals[:1], s=22, facecolors="white", edgecolors=color, linewidths=1.4, zorder=3)
            ax.annotate("cold", (i, vals[0]), xytext=(-5, 0), textcoords="offset points", ha="right",
                        va="center", fontsize=6.5, color=TEXT_2)
            if len(vals) > 1:
                vals = vals[1:]
            else:
                continue
        n = len(vals)
        offs = [((k % 7) - 3) * 0.045 for k in range(n)]
        ax.scatter([i + o for o in offs], vals, s=16, color=color, alpha=0.8, linewidths=0, zorder=3)
        med = statistics.median(vals)
        ax.plot([i - 0.28, i + 0.28], [med, med], color=TEXT, linewidth=1.4, zorder=4)
        ax.annotate(f"{med:.3g}", (i + 0.3, med), xytext=(2, 0), textcoords="offset points",
                    va="center", fontsize=7, color=TEXT)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, fontsize=7.5)
    ax.set_xlim(-0.6, len(labels) - 0.2)
    top = max((max(v) for v in groups if v), default=1) or 1
    ax.set_ylim(0, top * 1.18)


def diversity_cost(csvdir, figdir):
    build = read_csv(os.path.join(csvdir, "diversity_build.csv"))
    startup = read_csv(os.path.join(csvdir, "diversity_startup.csv"))
    rot = read_csv(os.path.join(csvdir, "diversity_rotation.csv"))
    if not build or not startup or not rot:
        return warn("diversity_build/startup/rotation.csv missing: skipping the diversification cost figure")
    kinds = [k for k in KIND_ORDER if any(r["kind"] == k for r in build)]
    fig, axes = plt.subplots(1, 4, figsize=(13, 3.3), gridspec_kw={"wspace": 0.42})
    strip(axes[0], [[num(r["build_secs"]) for r in build if r["kind"] == k] for k in kinds],
          [KIND_LABEL[k].replace(" ", "\n", 1) for k in kinds], [KIND_COLOR[k] for k in kinds], cold_first=True)
    axes[0].set_ylabel("build time (s)")
    axes[0].set_title("Build time", loc="left")
    strip(axes[1], [[num(r["size_bytes"]) / 1048576 for r in build if r["kind"] == k] for k in kinds],
          [KIND_LABEL[k].replace(" ", "\n", 1) for k in kinds], [KIND_COLOR[k] for k in kinds])
    axes[1].set_ylabel("binary size (MiB)")
    axes[1].set_title("Size", loc="left")
    strip(axes[2], [[num(r["startup_ms"]) for r in startup if r["label"].split("/")[0] == k] for k in kinds],
          [KIND_LABEL[k].replace(" ", "\n", 1) for k in kinds], [KIND_COLOR[k] for k in kinds])
    axes[2].set_ylabel("start-up until /health (ms)")
    axes[2].set_title("Start-up", loc="left")
    configs = [("identical", "identical\nbinaries", KIND_COLOR["baseline"]),
               ("diversified", "variant per\nmember", KIND_COLOR["native"])]
    strip(axes[3], [[num(r["duration_ms"]) for r in rot if r["config"] == c] for c, _, _ in configs],
          [lab for _, lab, _ in configs], [col for _, _, col in configs])
    axes[3].set_ylabel("rotation time (ms)")
    axes[3].set_title("MTD rotation", loc="left")
    save(fig, figdir, "diversity_cost")


def diversity_incus(csvdir, figdir):
    rows = read_csv(os.path.join(csvdir, "diversity_incus.csv"))
    if not rows:
        return print("[INFO] diversity_incus.csv not found (run scripts/run_diversity_incus_benchmark.sh on the Incus VM): skipping its figure")
    images = list(dict.fromkeys(r["image"] for r in rows))
    phases = [("launch_s", "container launch (warm image)"), ("push_s", "binary push"), ("start_s", "start until /health")]
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.3), gridspec_kw={"wspace": 0.35, "width_ratios": [2, 1]})
    width = 0.8 / len(phases)
    for j, (col, lab) in enumerate(phases):
        vals = []
        for img in images:
            vs = [num(r[col]) for r in rows if r["image"] == img and r.get("first_launch") != "yes"]
            vs = vs or [num(r[col]) for r in rows if r["image"] == img]
            vals.append(statistics.median(vs) if vs else 0)
        pos = [i + (j - (len(phases) - 1) / 2) * width for i in range(len(images))]
        bars = axes[0].bar(pos, vals, width=width * 0.92, color=SERIES[j], label=lab)
        for b, v in zip(bars, vals):
            axes[0].annotate(f"{v:.2f}", (b.get_x() + b.get_width() / 2, v), xytext=(0, 2),
                             textcoords="offset points", ha="center", fontsize=7, color=TEXT)
    axes[0].set_xticks(range(len(images)))
    axes[0].set_xticklabels(images)
    axes[0].set_ylabel("median time (s)")
    axes[0].set_title("Deploying a pool member per base image", loc="left")
    axes[0].legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3, fontsize=7)
    axes[0].set_ylim(0, axes[0].get_ylim()[1] * 1.12)
    disk = [statistics.median([num(r["rootfs_mib"]) for r in rows if r["image"] == img]) for img in images]
    bars = axes[1].bar(range(len(images)), disk, width=0.5, color=TEXT_2)
    for b, v in zip(bars, disk):
        axes[1].annotate(f"{v:.0f}", (b.get_x() + b.get_width() / 2, v), xytext=(0, 2),
                         textcoords="offset points", ha="center", fontsize=7, color=TEXT)
    axes[1].set_xticks(range(len(images)))
    axes[1].set_xticklabels(images)
    axes[1].set_ylim(0, max(disk + [1]) * 1.12)
    axes[1].set_ylabel("root file system (MiB)")
    axes[1].set_title("Disk per member", loc="left")
    save(fig, figdir, "diversity_incus")


def mtd_decoy(csvdir, figdir):
    """Decoys on retired endpoints (docs/design_mtd.md section 14): how long each client kept
    using a retired endpoint after its retirement, and how many hits the decoys logged."""
    rows = read_csv(os.path.join(csvdir, "mtd_decoy.csv"))
    if not rows:
        return warn("mtd_decoy.csv missing or empty: skipping the decoy figure")
    intervals = sorted({int(num(r["interval_s"])) for r in rows})
    # Same colors as mtd_attack_reach for the attackers; the sensors take the fourth slot
    sources = [("one_shot", "attacker, scans once", SERIES[0]), ("rescan_60s", "attacker, re-scans every 60 s", SERIES[1]),
               ("rescan_15s", "attacker, re-scans every 15 s", SERIES[2]), ("sensors", "legitimate sensors", SERIES[3])]
    sources = [s for s in sources if any(r["source"] == s[0] for r in rows)]
    get = lambda T, src: next((r for r in rows if int(num(r["interval_s"])) == T and r["source"] == src), None)
    fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.5), gridspec_kw={"wspace": 0.3})
    width = 0.8 / len(sources)
    for j, (key, label, color) in enumerate(sources):
        xs = [i + (j - (len(sources) - 1) / 2) * width for i in range(len(intervals))]
        mean = [num(get(T, key)["usage_mean_s"]) if get(T, key) else 0 for T in intervals]
        top = [num(get(T, key)["usage_max_s"]) if get(T, key) else 0 for T in intervals]
        hits = [num(get(T, key)["requests"]) if get(T, key) else 0 for T in intervals]
        axes[0].bar(xs, mean, width=width - 0.03, color=color, label=label)
        axes[0].scatter(xs, top, marker="_", s=90, color=TEXT, linewidths=1.4, zorder=3)
        for x, m, t in zip(xs, mean, top):
            if m > 0:
                axes[0].annotate(f"{m:.0f}" if m >= 1 else f"{m:.1f}", (x, t), textcoords="offset points", xytext=(0, 3),
                                 ha="center", fontsize=6.5, color=TEXT)
        axes[1].bar(xs, [h if h > 0 else float("nan") for h in hits], width=width - 0.03, color=color)
        for x, h in zip(xs, hits):
            if h > 0:
                axes[1].annotate(f"{h:.0f}", (x, h), textcoords="offset points", xytext=(0, 2), ha="center", fontsize=6.5, color=TEXT)
    axes[0].scatter([], [], marker="_", s=90, color=TEXT, linewidths=1.4, label="longest on one endpoint")
    axes[0].set_ylabel("last hit after retirement (s)")
    axes[0].set_title("Retired endpoint still in use (mean per endpoint)", loc="left", fontsize=10)
    axes[1].set_yscale("log")
    axes[1].set_ylim(bottom=1, top=max(num(r["requests"]) for r in rows) * 3)
    axes[1].yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    axes[1].set_ylabel("requests answered by decoys (410)")
    axes[1].set_title("Decoy hits per client (log scale)", loc="left", fontsize=10)
    for ax in axes:
        ax.set_xticks(range(len(intervals)))
        ax.set_xticklabels([f"{T} s" for T in intervals])
        ax.set_xlabel("proactive rotation interval T (jitter T/3)")
        ax.grid(axis="x", visible=False)
    axes[0].set_ylim(bottom=0)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=len(labels), bbox_to_anchor=(0.5, -0.08), fontsize=8)
    save(fig, figdir, "mtd_decoy")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results"))
    args = ap.parse_args()
    csvdir = os.path.join(args.results, "csv")
    figdir = os.path.join(args.results, "figures")
    if not os.path.isdir(csvdir):
        print(f"[ERROR] {csvdir} does not exist: run the benchmarks first")
        return 1
    os.makedirs(figdir, exist_ok=True)
    bft_effectiveness(csvdir, figdir)
    bft_scalability(csvdir, figdir)
    storage_baseline(csvdir, figdir)
    mtd_figures(csvdir, figdir)
    mtd_decoy(csvdir, figdir)
    registry_load(csvdir, figdir)
    diversity_gadgets(csvdir, figdir)
    diversity_cost(csvdir, figdir)
    diversity_incus(csvdir, figdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
