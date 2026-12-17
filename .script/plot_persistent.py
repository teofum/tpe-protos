#!/usr/bin/env python3
"""Plot persistent workload CSV results (throwaway analysis script)."""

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
        raise SystemExit("empty csv")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", help="persistent results CSV")
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="output png path (default: alongside csv)",
    )
    args = parser.parse_args()

    rows = load_rows(args.csv_path)
    samples = defaultdict(list)
    for r in rows:
        interval_ms = int(r["interval_ms"])
        if interval_ms <= 0:
            continue
        sessions = int(r["current_sessions"])
        c2r = int(r["relayed_c2r_bytes_per_sec"])
        r2c = int(r["relayed_r2c_bytes_per_sec"])
        samples[sessions].append((c2r, r2c))

    if not samples:
        raise SystemExit("no samples with positive interval")

    xs = sorted(samples)
    mean_c2r = [
        sum(v[0] for v in samples[x]) / len(samples[x])
        for x in xs
    ]
    mean_r2c = [
        sum(v[1] for v in samples[x]) / len(samples[x])
        for x in xs
    ]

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
    ax.yaxis.set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1e6:.0f}M")
    )
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right")
    fig.savefig(args.output or os.path.join(
        os.path.dirname(os.path.abspath(args.csv_path)),
        "persistent_throughput_vs_sessions.png",
    ), dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    sys.exit(main())
