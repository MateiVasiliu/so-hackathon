#!/usr/bin/env python3
"""Plot the observer output in results/*.json.

Each results file is JSON Lines (one object per second) written by run.sh as
results/<workload>-<ipc>-<role>.json.  The script writes PNG figures to
plots/ and prints a Markdown summary table that can be pasted into REPORT.md.

Usage:
    python3 scripts/plot_results.py [--results DIR] [--out DIR] [--keep-first]
"""

import argparse
import glob
import json
import os
import sys
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")  # write files, no display needed
import matplotlib.pyplot as plt  # noqa: E402

WORKLOADS = ["market-data", "cpu-intensive", "io-intensive"]
IPCS = ["shm", "unix", "net"]
ROLES = ["consumer", "producer"]
BUCKETS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]

# Fixed colours: an IPC (or syscall) keeps its colour in every figure.
IPC_COLORS = {"shm": "#257de0", "unix": "#f47230", "net": "#00b894"}
# One hue, light -> dark: darker bucket = slower syscall.
BUCKET_COLORS = ["#84b9f3", "#519ced", "#257de0", "#1b64be", "#0f4a96"]
SYSCALL_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600",
                  "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
OTHER_COLOR = "#c8c8c8"
SHORT = {"market-data": "md", "cpu-intensive": "cpu", "io-intensive": "io"}
TEXT = "#191919"
GRID = "#e6e6e6"

TOP_SYSCALLS = len(SYSCALL_COLORS)


def parse_name(path):
    """results/market-data-shm-consumer.json -> (market-data, shm, consumer)"""
    stem = os.path.splitext(os.path.basename(path))[0]
    parts = stem.rsplit("-", 2)
    if len(parts) != 3:
        return None
    return tuple(parts)


def load_results(results_dir, keep_first):
    """Return {(workload, ipc, role): [sample, ...]}."""
    runs = {}
    for path in sorted(glob.glob(os.path.join(results_dir, "*.json"))):
        key = parse_name(path)
        if key is None:
            print(f"skipping {path}: unexpected file name", file=sys.stderr)
            continue
        samples = []
        with open(path) as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    samples.append(json.loads(line))
                except json.JSONDecodeError as e:
                    print(f"{path}:{lineno}: bad JSON ({e})", file=sys.stderr)
        # The first interval starts when the observer attaches, mid-second,
        # so it is usually incomplete.
        if not keep_first and len(samples) > 1:
            samples = samples[1:]
        if samples:
            runs[key] = samples
    return runs


def mean(values):
    values = list(values)
    return sum(values) / len(values) if values else 0.0


def style_axes(ax):
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color("#9c9c9c")
    ax.tick_params(colors=TEXT, labelsize=9)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def save(fig, out_dir, name):
    path = os.path.join(out_dir, name)
    fig.savefig(path, dpi=150, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"wrote {path}")


def plot_syscall_totals(runs, out_dir):
    """Total syscalls per run, grouped by workload, one bar per IPC.

    Every variant of a workload moves the same messages, so the total is
    comparable across IPC mechanisms; a mean per second is not, because the
    runs last different times (a TCP producer can finish in one second).
    """
    fig, axes = plt.subplots(1, len(ROLES), figsize=(11, 4), squeeze=False,
                             layout="constrained")
    width = 0.26
    for ax, role in zip(axes[0], ROLES):
        for i, ipc in enumerate(IPCS):
            xs, ys = [], []
            for w, workload in enumerate(WORKLOADS):
                samples = runs.get((workload, ipc, role))
                if samples is None:
                    continue
                xs.append(w + (i - 1) * width)
                ys.append(sum(s.get("syscall_count", 0) for s in samples))
            bars = ax.bar(xs, ys, width - 0.02, label=ipc,
                          color=IPC_COLORS[ipc])
            ax.bar_label(bars, fmt="%d", fontsize=7, color=TEXT, padding=2)
        ax.set_yscale("log")
        ax.set_xticks(range(len(WORKLOADS)), WORKLOADS)
        ax.set_title(role, color=TEXT, fontsize=11)
        ax.set_ylabel("syscalls per run (log scale)", color=TEXT)
        style_axes(ax)
    axes[0][0].legend(title="IPC", frameon=False, fontsize=9,
                      loc="upper left")
    fig.suptitle("Total syscalls per run (market-data: 100 messages, "
                 "io-intensive: 10,000, cpu-intensive: 10,000 values, "
                 "50,000 for shm)", color=TEXT, fontsize=11)
    save(fig, out_dir, "syscall_totals.png")


def plot_duration_hist(runs, out_dir, role):
    """Share of syscalls in each duration bucket, 100% stacked per IPC."""
    fig, axes = plt.subplots(len(WORKLOADS), 1, figsize=(9, 6), sharex=True,
                             squeeze=False)
    for ax, workload in zip(axes[:, 0], WORKLOADS):
        labels, shares = [], []
        for ipc in IPCS:
            samples = runs.get((workload, ipc, role))
            if samples is None:
                continue
            totals = [0] * len(BUCKETS)
            for s in samples:
                for b, v in enumerate(s.get("syscall_duration_histogram", [])):
                    totals[b] += v
            total = sum(totals)
            labels.append(f"{ipc} (n={total})")
            shares.append([100.0 * v / total if total else 0 for v in totals])
        left = [0.0] * len(labels)
        for b, name in enumerate(BUCKETS):
            widths = [row[b] for row in shares]
            ax.barh(labels, widths, left=left, color=BUCKET_COLORS[b],
                    edgecolor="white", linewidth=1, label=name)
            left = [l + w for l, w in zip(left, widths)]
        ax.set_title(workload, color=TEXT, fontsize=10, loc="left")
        ax.set_xlim(0, 100)
        style_axes(ax)
        ax.grid(axis="y", visible=False)
        ax.grid(axis="x", color=GRID, linewidth=0.8)
        ax.invert_yaxis()
    axes[-1, 0].set_xlabel("% of syscalls in the run", color=TEXT)
    axes[0, 0].legend(title="duration", ncols=len(BUCKETS), frameon=False,
                      fontsize=8, loc="lower left", bbox_to_anchor=(0, 1.15))
    fig.suptitle(f"Syscall duration distribution ({role})", color=TEXT,
                 y=1.04)
    save(fig, out_dir, f"duration_hist_{role}.png")


def syscall_totals(samples):
    totals = defaultdict(int)
    for s in samples:
        for name, st in s.get("syscalls", {}).items():
            totals[name] += st.get("count", 0)
    return totals


def plot_top_syscalls(runs, out_dir, role):
    """Which syscalls each variant makes, as a share of all its syscalls."""
    keys = [(w, i, role) for w in WORKLOADS for i in IPCS
            if (w, i, role) in runs]
    per_run = {k: syscall_totals(runs[k]) for k in keys}
    keys = [k for k in keys if sum(per_run[k].values())]
    if not keys:
        print(f"no per-syscall data for {role}, skipping top_syscalls")
        return

    # Same syscall -> same colour in every bar: rank once, over all runs.
    overall = defaultdict(int)
    for k in keys:
        for name, n in per_run[k].items():
            overall[name] += n / sum(per_run[k].values())
    top = sorted(overall, key=overall.get, reverse=True)[:TOP_SYSCALLS]
    series = top + ["other"]
    colors = SYSCALL_COLORS[:len(top)] + [OTHER_COLOR]

    # Leave a gap between workload groups.
    xs, x, last = [], 0.0, None
    for w, _, _ in keys:
        if last is not None and w != last:
            x += 0.5
        xs.append(x)
        x, last = x + 1, w
    labels = [f"{i}\n{SHORT.get(w, w)}" for w, i, _ in keys]
    bottom = [0.0] * len(keys)
    fig, ax = plt.subplots(figsize=(max(6, 0.9 * len(keys) + 2), 5),
                           layout="constrained")
    for name, color in zip(series, colors):
        heights = []
        for k in keys:
            total = sum(per_run[k].values())
            if name == "other":
                n = total - sum(per_run[k].get(t, 0) for t in top)
            else:
                n = per_run[k].get(name, 0)
            heights.append(100.0 * n / total)
        ax.bar(xs, heights, 0.7, bottom=bottom, color=color,
               edgecolor="white", linewidth=1, label=name)
        bottom = [b + h for b, h in zip(bottom, heights)]
    ax.set_xticks(xs, labels)
    ax.set_ylim(0, 100)
    ax.set_ylabel("% of syscalls", color=TEXT)
    ax.tick_params(axis="x", labelsize=8)
    ax.set_xlabel("md = market-data, cpu = cpu-intensive, "
                  "io = io-intensive", color=TEXT, fontsize=8)
    style_axes(ax)
    ax.legend(title="syscall", frameon=False, fontsize=8,
              loc="upper left", bbox_to_anchor=(1.01, 1))
    ax.set_title(f"Syscall mix per variant ({role})", color=TEXT)
    save(fig, out_dir, f"top_syscalls_{role}.png")


def plot_timeseries(runs, out_dir, role, field, ylabel):
    """One panel per workload, one line per IPC, over the run's seconds."""
    present = [w for w in WORKLOADS
               if any((w, i, role) in runs for i in IPCS)]
    if not present:
        return
    fig, axes = plt.subplots(1, len(present), figsize=(4 * len(present), 3.8),
                             squeeze=False, layout="constrained")
    for ax, workload in zip(axes[0], present):
        for ipc in IPCS:
            samples = runs.get((workload, ipc, role))
            if not samples or field not in samples[0]:
                continue
            t0 = samples[0].get("timestamp", 0)
            ts = [s.get("timestamp", 0) - t0 for s in samples]
            ys = [s.get(field, 0) for s in samples]
            ax.plot(ts, ys, color=IPC_COLORS[ipc], linewidth=2, marker="o",
                    markersize=4, label=ipc)
        ax.set_title(workload, color=TEXT, fontsize=10)
        ax.set_xlabel("seconds since first sample", color=TEXT)
        ax.set_ylim(bottom=0)
        style_axes(ax)
    axes[0][0].set_ylabel(ylabel, color=TEXT)
    handles, names = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, names, title="IPC", frameon=False, fontsize=8,
               loc="outside right upper")
    fig.suptitle(f"{ylabel} over time ({role})", color=TEXT)
    save(fig, out_dir, f"timeseries_{field}_{role}.png")


def print_summary(runs):
    """Markdown table with the numbers behind the figures."""
    print()
    print("| workload | ipc | role | samples | syscalls | syscalls/s "
          "| errors/s | cpu % | ctx switches/s | top syscall |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for (w, i, r), samples in sorted(runs.items()):
        totals = syscall_totals(samples)
        top = max(totals, key=totals.get) if totals else "-"
        print(f"| {w} | {i} | {r} | {len(samples)} "
              f"| {sum(s.get('syscall_count', 0) for s in samples)} "
              f"| {mean(s.get('syscall_count', 0) for s in samples):.0f} "
              f"| {mean(s.get('syscall_errors', 0) for s in samples):.1f} "
              f"| {mean(s.get('cpu_percent', 0) for s in samples):.1f} "
              f"| {mean(s.get('context_switches', 0) for s in samples):.0f} "
              f"| {top} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", default="results",
                        help="directory with *.json files (default: results)")
    parser.add_argument("--out", default="plots",
                        help="output directory (default: plots)")
    parser.add_argument("--keep-first", action="store_true",
                        help="keep the first (usually partial) sample")
    args = parser.parse_args()

    runs = load_results(args.results, args.keep_first)
    if not runs:
        sys.exit(f"no samples found in {args.results}/*.json")
    os.makedirs(args.out, exist_ok=True)

    plot_syscall_totals(runs, args.out)
    for role in ROLES:
        if not any(r == role for _, _, r in runs):
            continue
        plot_duration_hist(runs, args.out, role)
        plot_top_syscalls(runs, args.out, role)
        plot_timeseries(runs, args.out, role, "syscall_count", "syscalls / s")
        plot_timeseries(runs, args.out, role, "cpu_percent", "CPU %")
        plot_timeseries(runs, args.out, role, "context_switches",
                        "context switches / s")
    print_summary(runs)


if __name__ == "__main__":
    main()
