#!/usr/bin/env python3
"""Plot combined workload CSV results (throwaway analysis script)."""

import argparse
import csv
import os
import sys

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


def plot_status_deltas(rows, out_path):
    t = [int(r["elapsed_ms"]) / 1000.0 for r in rows]
    status_columns = [
        "d_replies_success",
        "d_aborted_sessions",
        "d_no_method_sessions",
        "d_auth_fail_sessions",
    ]
    status_columns += [
        c for c in rows[0].keys()
        if c.startswith("d_replies_") and c != "d_replies_success"
    ]
    short_labels = {
        "d_replies_success": "success",
        "d_aborted_sessions": "aborted",
        "d_no_method_sessions": "no_method",
        "d_auth_fail_sessions": "auth_fail",
    }
    series = []
    labels = []
    for col in status_columns:
        values = [int(r[col]) for r in rows]
        if sum(values) == 0:
            continue
        if col.startswith("d_replies_") and col != "d_replies_success":
            label = col[len("d_replies_"):]
        else:
            label = short_labels[col]
        labels.append(label)
        series.append(values)

    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    colors = []
    palette = plt.get_cmap("tab10")
    for i, label in enumerate(labels):
        if label == "success":
            colors.append("#2ca02c")
        elif label == "aborted":
            colors.append("#d62728")
        else:
            colors.append(palette(i % 10))
    ax.stackplot(t, *series, labels=labels, colors=colors, alpha=0.85)
    ax.set_xlabel("Elapsed time (s)")
    ax.set_ylabel("Session outcome delta since previous sample")
    ax.set_title("Combined: session outcome deltas vs time")
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_attempts_and_sessions(rows, out_path):
    t = [int(r["elapsed_ms"]) / 1000.0 for r in rows]
    active = [int(r["tester_active"]) for r in rows]
    current = [int(r["current_sessions"]) for r in rows]
    persistent_target = [int(r["target_persistent_sessions"]) for r in rows]

    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    ax.plot(
        t,
        active,
        color="#1f77b4",
        linewidth=1.4,
        label="tester active attempts",
    )
    ax.set_xlabel("Elapsed time (s)")
    ax.set_ylabel("Tester active attempts")
    ax.grid(True, alpha=0.3)

    ax2 = ax.twinx()
    ax2.plot(
        t,
        current,
        color="#ff7f0e",
        linewidth=1.6,
        label="server current sessions",
    )
    ax2.plot(
        t,
        persistent_target,
        color="#d62728",
        linestyle="--",
        linewidth=1.4,
        label="target persistent sessions",
    )
    ax2.set_yscale("log")
    ax2.set_ylabel("Server sessions (log scale)")

    lines1, labels1 = ax.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax.legend(lines1 + lines2, labels1 + labels2, loc="upper left")
    ax.set_title("Combined: active attempts and server concurrent sessions vs time")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", help="combined results CSV")
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="output png path (default: alongside csv)",
    )
    args = parser.parse_args()

    rows = [r for r in load_rows(args.csv_path) if int(r["interval_ms"]) > 0]
    rows.sort(key=lambda r: int(r["elapsed_ms"]))
    if not rows:
        raise SystemExit("no samples with positive interval")

    t = [int(r["elapsed_ms"]) / 1000.0 for r in rows]
    c2r = [int(r["relayed_c2r_bytes_per_sec"]) for r in rows]
    r2c = [int(r["relayed_r2c_bytes_per_sec"]) for r in rows]
    short_target = [int(r["target_ramp_sessions"]) for r in rows]
    persistent_target = [int(r["target_persistent_sessions"]) for r in rows]

    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    ax.plot(t, c2r, color="#1f77b4", linewidth=1.4, label="c2r throughput")
    ax.plot(t, r2c, color="#ff7f0e", linewidth=1.4, label="r2c throughput")
    ax.set_xlabel("Elapsed time (s)")
    ax.set_ylabel("Server relayed throughput (bytes/s)")
    ax.yaxis.set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1e6:.0f}M")
    )
    ax.grid(True, alpha=0.3)

    ax2 = ax.twinx()
    ax2.plot(
        t,
        short_target,
        color="#2ca02c",
        linestyle="--",
        linewidth=1.5,
        label="target short sessions",
    )
    ax2.plot(
        t,
        persistent_target,
        color="#d62728",
        linestyle=":",
        linewidth=2.0,
        label="target persistent sessions",
    )
    ax2.set_yscale("log")
    ax2.set_ylabel("Target sessions (log scale)")

    lines1, labels1 = ax.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax.legend(lines1 + lines2, labels1 + labels2, loc="upper left")
    ax.set_title("Combined: throughput and target short/persistent load vs time")
    out_dir = os.path.dirname(os.path.abspath(args.csv_path))
    p1 = args.output or os.path.join(
        out_dir,
        "combined_throughput_and_load_vs_time.png",
    )
    p2 = os.path.join(out_dir, "combined_status_deltas_vs_time.png")
    p3 = os.path.join(out_dir, "combined_attempts_and_sessions_vs_time.png")
    fig.savefig(p1, dpi=150)
    plt.close(fig)
    plot_status_deltas(rows, p2)
    plot_attempts_and_sessions(rows, p3)
    print(p1)
    print(p2)
    print(p3)


if __name__ == "__main__":
    sys.exit(main())
