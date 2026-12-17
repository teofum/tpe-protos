#!/usr/bin/env python3
"""Plot ramp tester CSV results (throwaway analysis script)."""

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


def plot_attempts_vs_sessions(rows, out_path):
    attempts = [int(r["tester_active"]) for r in rows]
    sessions = [int(r["current_sessions"]) for r in rows]
    elapsed_s = [int(r["elapsed_ms"]) / 1000.0 for r in rows]

    fig, ax = plt.subplots(figsize=(10, 6), constrained_layout=True)
    sc = ax.scatter(
        attempts,
        sessions,
        c=elapsed_s,
        cmap="viridis",
        s=14,
        alpha=0.75,
        edgecolors="none",
    )
    peak_idx = max(range(len(rows)), key=lambda i: sessions[i])
    ax.annotate(
        f"peak server sessions: {sessions[peak_idx]:,} "
        f"(attempts {attempts[peak_idx]:,})",
        (attempts[peak_idx], sessions[peak_idx]),
        textcoords="offset points",
        xytext=(8, 8),
        fontsize=8,
    )
    ax.set_xlabel("Active attempts (tester_active)")
    ax.set_ylabel("Server concurrent sessions (current_sessions)")
    ax.set_title("Ramp: active attempts vs actual server concurrent sessions")
    ax.grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax, label="Elapsed time (s)")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def status_columns(rows):
    columns = [
        c
        for c in rows[0].keys()
        if c.startswith("d_replies_")
    ]
    columns += ["d_aborted_sessions", "d_no_method_sessions", "d_auth_fail_sessions"]

    short_labels = {
        "d_aborted_sessions": "aborted",
        "d_no_method_sessions": "no_method",
        "d_auth_fail_sessions": "auth_fail",
    }
    used = []
    for col in columns:
        if sum(int(r[col]) for r in rows) > 0:
            if col.startswith("d_replies_"):
                label = col[len("d_replies_"):]
            else:
                label = short_labels[col]
            used.append((label, col))
    return used


def plot_status_deltas(rows, out_path, x_axis):
    if x_axis == "attempts":
        x = [int(r["tester_active"]) for r in rows]
        x_label = "Active attempts (tester_active)"
    else:
        x = [int(r["current_sessions"]) for r in rows]
        x_label = "Server concurrent sessions (current_sessions)"

    columns = status_columns(rows)
    if not columns:
        raise SystemExit("no nonzero status delta columns")

    order = sorted(range(len(rows)), key=lambda i: (x[i], int(rows[i]["elapsed_ms"])))
    x_sorted = [x[i] for i in order]
    series = [
        [int(rows[i][col]) for i in order]
        for _, col in columns
    ]
    labels = [label for label, _ in columns]

    colors = []
    palette = plt.get_cmap("tab10")
    for i, label in enumerate(labels):
        if label == "success":
            colors.append("#2ca02c")
        elif label == "aborted":
            colors.append("#d62728")
        else:
            colors.append(palette(i % 10))

    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    ax.stackplot(x_sorted, *series, labels=labels, colors=colors, alpha=0.85)
    ax.set_xlabel(x_label)
    ax.set_ylabel("Session outcome delta since previous sample")
    ax.set_title(
        "Ramp: session status deltas vs offered load "
        f"({x_axis} on x axis)"
    )
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper left")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def session_rate(r):
    interval_ms = int(r["interval_ms"])
    if interval_ms <= 0:
        return None
    return int(r["d_total_sessions"]) * 1000.0 / interval_ms


def plot_throughput(rows, out_path):
    rates = []
    c2r = []
    r2c = []
    for r in rows:
        rate = session_rate(r)
        if rate is None:
            continue
        rates.append(rate)
        c2r.append(int(r["relayed_c2r_bytes_per_sec"]))
        r2c.append(int(r["relayed_r2c_bytes_per_sec"]))

    fig, ax = plt.subplots(figsize=(10, 6), constrained_layout=True)
    ax.scatter(
        rates,
        c2r,
        s=14,
        alpha=0.7,
        label="client -> remote (c2r)",
        color="#1f77b4",
        edgecolors="none",
    )
    ax.scatter(
        rates,
        r2c,
        s=14,
        alpha=0.7,
        label="remote -> client (r2c)",
        color="#ff7f0e",
        edgecolors="none",
    )
    ax.set_xlabel("Session admission rate (sessions/s)")
    ax.set_ylabel("Relayed throughput (bytes/s)")
    ax.set_title("Ramp: relayed throughput vs session admission rate")
    ax.xaxis.set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1000:.0f}k")
    )
    ax.yaxis.set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1e6:.0f}M")
    )
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_session_throughput(rows, out_path):
    attempts = []
    rates = []
    elapsed_s = []
    for r in rows:
        rate = session_rate(r)
        if rate is None:
            continue
        attempts.append(int(r["tester_active"]))
        rates.append(rate)
        elapsed_s.append(int(r["elapsed_ms"]) / 1000.0)

    fig, ax = plt.subplots(figsize=(10, 6), constrained_layout=True)
    sc = ax.scatter(
        attempts,
        rates,
        c=elapsed_s,
        cmap="viridis",
        s=14,
        alpha=0.75,
        edgecolors="none",
    )
    ax.set_xlabel("Active attempts (tester_active)")
    ax.set_ylabel("Session admission rate (sessions/s)")
    ax.set_title("Ramp: session throughput vs active attempts")
    ax.yaxis.set_major_formatter(
        matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1000:.0f}k")
    )
    ax.grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax, label="Elapsed time (s)")
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", help="ramp results CSV")
    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="output directory (default: alongside csv)",
    )
    parser.add_argument(
        "--x-axis",
        choices=("attempts", "sessions"),
        default="attempts",
        help="load metric for the status breakdown chart (default: attempts)",
    )
    args = parser.parse_args()

    rows = load_rows(args.csv_path)
    out_dir = args.output_dir or os.path.dirname(os.path.abspath(args.csv_path))
    os.makedirs(out_dir, exist_ok=True)

    p1 = os.path.join(out_dir, "active_attempts_vs_server_sessions.png")
    p2 = os.path.join(out_dir, "status_deltas_vs_load.png")
    p3 = os.path.join(out_dir, "throughput_vs_load.png")
    p4 = os.path.join(out_dir, "session_throughput_vs_active_attempts.png")
    plot_attempts_vs_sessions(rows, p1)
    plot_status_deltas(rows, p2, args.x_axis)
    plot_throughput(rows, p3)
    plot_session_throughput(rows, p4)
    print(p1)
    print(p2)
    print(p3)
    print(p4)


if __name__ == "__main__":
    sys.exit(main())
