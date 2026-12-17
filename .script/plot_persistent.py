#!/usr/bin/env python3
"""Persistent workload plots (throwaway analysis script)."""

import argparse
import csv
import os
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker


def load_rows(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise SystemExit(f"empty csv: {path}")
    return rows


def samples_by_sessions(rows):
    samples = defaultdict(list)
    for r in rows:
        interval_ms = int(r["interval_ms"])
        if interval_ms <= 0:
            continue
        sessions = int(r["current_sessions"])
        samples[sessions].append(
            (
                int(r["relayed_c2r_bytes_per_sec"]),
                int(r["relayed_r2c_bytes_per_sec"]),
            )
        )
    if not samples:
        raise SystemExit("no samples with positive interval")
    return samples


def mean_series(samples):
    xs = sorted(samples)
    mean_c2r = [
        sum(v[0] for v in samples[x]) / len(samples[x])
        for x in xs
    ]
    mean_r2c = [
        sum(v[1] for v in samples[x]) / len(samples[x])
        for x in xs
    ]
    return xs, mean_c2r, mean_r2c


def fmt_millions(v, _):
    return f"{v / 1e6:.0f}M"


def plot_throughput_vs_sessions(rows, out_path):
    samples = samples_by_sessions(rows)
    xs, mean_c2r, mean_r2c = mean_series(samples)

    fig, ax = plt.subplots(figsize=(10, 6), constrained_layout=True)
    for x in xs:
        for c2r, r2c in samples[x]:
            ax.scatter(x, c2r, s=12, alpha=0.25, color="#1f77b4", edgecolors="none")
            ax.scatter(x, r2c, s=12, alpha=0.25, color="#ff7f0e", edgecolors="none")
    ax.plot(
        xs,
        mean_c2r,
        color="#1f77b4",
        linewidth=1.8,
        marker="o",
        markersize=3,
        label="client -> remote (c2r mean)",
    )
    ax.plot(
        xs,
        mean_r2c,
        color="#ff7f0e",
        linewidth=1.8,
        marker="o",
        markersize=3,
        label="remote -> client (r2c mean)",
    )

    peak_idx = max(range(len(xs)), key=lambda i: mean_c2r[i])
    ax.annotate(
        f"peak ~{mean_c2r[peak_idx] / 1e6:.0f} MB/s at {xs[peak_idx]} session(s)",
        (xs[peak_idx], mean_c2r[peak_idx]),
        textcoords="offset points",
        xytext=(8, 8),
        fontsize=8,
    )
    ax.annotate(
        f"{mean_c2r[-1] / 1e6:.0f} MB/s at {xs[-1]} sessions",
        (xs[-1], mean_c2r[-1]),
        textcoords="offset points",
        xytext=(-90, 20),
        fontsize=8,
    )

    ax.set_xlabel("Server active sessions (current_sessions)")
    ax.set_ylabel("Server relayed throughput (bytes/s)")
    ax.set_title("Persistent: server throughput vs number of sessions")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(fmt_millions))
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_per_session_throughput(rows, out_path):
    samples = samples_by_sessions(rows)
    xs, mean_c2r, mean_r2c = mean_series(samples)
    per_c2r = [mean_c2r[i] / xs[i] for i in range(len(xs))]
    per_r2c = [mean_r2c[i] / xs[i] for i in range(len(xs))]

    fig, ax = plt.subplots(figsize=(10, 6), constrained_layout=True)
    ax.plot(
        xs,
        per_c2r,
        color="#1f77b4",
        linewidth=1.8,
        marker="o",
        markersize=3,
        label="client -> remote (c2r/session)",
    )
    ax.plot(
        xs,
        per_r2c,
        color="#ff7f0e",
        linewidth=1.8,
        marker="o",
        markersize=3,
        label="remote -> client (r2c/session)",
    )
    ax.annotate(
        f"{per_c2r[0] / 1e6:.1f} MB/s at 1 session",
        (xs[0], per_c2r[0]),
        textcoords="offset points",
        xytext=(8, -12),
        fontsize=8,
    )
    ax.annotate(
        f"{per_c2r[-1] / 1e6:.2f} MB/s at {xs[-1]} sessions",
        (xs[-1], per_c2r[-1]),
        textcoords="offset points",
        xytext=(-120, 18),
        fontsize=8,
    )
    ax.set_xlabel("Server active sessions (current_sessions)")
    ax.set_ylabel("Per-session relayed throughput (bytes/s)")
    ax.set_title("Persistent: per-session throughput vs number of sessions")
    ax.yaxis.set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1e6:.0f}M")
    )
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_timeline(rows, out_path):
    rows = [r for r in rows if int(r["interval_ms"]) > 0]
    rows.sort(key=lambda r: int(r["elapsed_ms"]))
    t = [int(r["elapsed_ms"]) / 1000.0 for r in rows]
    c2r = [int(r["relayed_c2r_bytes_per_sec"]) for r in rows]
    r2c = [int(r["relayed_r2c_bytes_per_sec"]) for r in rows]
    sessions = [int(r["current_sessions"]) for r in rows]

    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    ax.plot(t, c2r, color="#1f77b4", linewidth=1.2, alpha=0.8, label="c2r throughput")
    ax.plot(t, r2c, color="#ff7f0e", linewidth=1.2, alpha=0.8, label="r2c throughput")
    ax.set_xlabel("Elapsed time (s)")
    ax.set_ylabel("Server relayed throughput (bytes/s)")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(fmt_millions))
    ax.grid(True, alpha=0.3)

    ax2 = ax.twinx()
    ax2.plot(
        t,
        sessions,
        color="black",
        linestyle="--",
        linewidth=1.5,
        label="active sessions",
    )
    ax2.set_ylabel("Server active sessions")

    lines1, labels1 = ax.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax.legend(lines1 + lines2, labels1 + labels2, loc="upper right")
    ax.set_title("Persistent: server throughput and session count vs time")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_multi_tester_comparison(runs, out_path):
    fig, ax = plt.subplots(figsize=(10, 6), constrained_layout=True)
    colors = ["#1f77b4", "#2ca02c", "#d62728", "#9467bd", "#8c564b"]
    for i, (label, rows) in enumerate(runs):
        samples = samples_by_sessions(rows)
        xs, mean_c2r, mean_r2c = mean_series(samples)
        total = [(mean_c2r[j] + mean_r2c[j]) for j in range(len(xs))]
        ax.plot(
            xs,
            total,
            color=colors[i % len(colors)],
            linewidth=1.8,
            marker="o",
            markersize=3,
            label=label,
        )
    ax.set_xlabel("Total server active sessions (current_sessions)")
    ax.set_ylabel("Server throughput both directions (bytes/s)")
    ax.set_title("Persistent: multi-tester throughput comparison vs total sessions")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(fmt_millions))
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def parse_compare(value):
    if "=" not in value:
        raise SystemExit("--compare expects LABEL=PATH")
    label, path = value.split("=", 1)
    if not label or not path:
        raise SystemExit("--compare expects LABEL=PATH")
    return label, path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", help="persistent results CSV")
    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="output directory (default: alongside csv)",
    )
    parser.add_argument(
        "--compare",
        action="append",
        default=[],
        metavar="LABEL=PATH",
        help="run for multi-tester comparison plot (repeatable)",
    )
    args = parser.parse_args()

    rows = load_rows(args.csv_path)
    out_dir = args.output_dir or os.path.dirname(os.path.abspath(args.csv_path))
    os.makedirs(out_dir, exist_ok=True)

    p1 = os.path.join(out_dir, "persistent_throughput_vs_sessions.png")
    p2 = os.path.join(out_dir, "persistent_per_session_throughput_vs_sessions.png")
    p3 = os.path.join(out_dir, "persistent_throughput_and_sessions_vs_time.png")
    plot_throughput_vs_sessions(rows, p1)
    plot_per_session_throughput(rows, p2)
    plot_timeline(rows, p3)
    print(p1)
    print(p2)
    print(p3)

    if args.compare:
        runs = [(label, load_rows(path)) for label, path in map(parse_compare, args.compare)]
        p4 = os.path.join(out_dir, "persistent_multi_tester_comparison.png")
        plot_multi_tester_comparison(runs, p4)
        print(p4)


if __name__ == "__main__":
    sys.exit(main())
