"""Figures for the three experiments (spec Section 10.4), drawn from summary.csv only.

Usage (from the repo root)::

    python3 -m experiments.plot --results results/

Writes PNG (150 dpi) and PDF into ``<results>/figures/``:

* ``e1_dist_time``          distribution time vs N, cs and p2p, with both lower bounds
* ``e1_seed_share``         seed upload share vs N (p2p)
* ``e2_dist_time_retrans``  distribution time and retransmission % vs transit loss (two panels)
* ``e3_dist_time_vs_rtt``   distribution time vs transit RTT
* ``e2_subnet_tput``        mean leecher throughput per LAN vs loss, one panel per mode

Points are the mean over included runs, error bars one sample standard
deviation. A figure whose data is absent is skipped with a warning; a cell with
no included runs is simply not drawn. Nothing is interpolated.
"""
import argparse
import os
import sys
from typing import List, Optional, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402  (backend must be chosen first)
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from common.addressing import LANS  # noqa: E402
from experiments.analyze import bounds  # noqa: E402

MODES = ["cs", "p2p"]
MODE_COLORS = {"cs": "#eb6834", "p2p": "#2a78d6"}
MODE_LABELS = {"cs": "Client-server", "p2p": "P2P swarm"}
MODE_MARKERS = {"cs": "s", "p2p": "o"}
LAN_STYLE = {"A": ("#1baf7a", ""), "B": ("#6250d6", "//"), "C": ("#e87ba4", "xx")}
GRID_COLOR = "#e1e0d9"
TEXT_SECONDARY = "#52514e"
ERRBAR_NOTE = "Points: mean over runs; error bars: ±1 sample std."


def _style(ax) -> None:
    ax.grid(True, color=GRID_COLOR, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)


def _series(summary: pd.DataFrame, exp: str, mode: str, metric: str
            ) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """(x, mean, std) of one mode's metric, sorted by x, cells without a mean dropped."""
    rows = summary[(summary["exp"] == exp) & (summary["mode"] == mode)]
    rows = rows[rows[metric + "_mean"].notna() & rows["x_value"].notna()]
    rows = rows.sort_values("x_value")
    return (rows["x_value"].to_numpy(float), rows[metric + "_mean"].to_numpy(float),
            rows[metric + "_std"].to_numpy(float))


def _error_bars(ax, x, mean, std, color, capsize=4) -> None:
    """Draw +-std bars only where a std exists (a single-run cell has none)."""
    has_std = np.isfinite(std)
    if has_std.any():
        ax.errorbar(x[has_std], mean[has_std], yerr=std[has_std], fmt="none", ecolor=color,
                    elinewidth=1.5, capsize=capsize)


def _plot_modes(ax, summary, exp, metric, modes=MODES) -> bool:
    """Error-bar line per mode; True if anything was drawn."""
    drawn = False
    for mode in modes:
        x, mean, std = _series(summary, exp, mode, metric)
        if not len(x):
            continue
        ax.plot(x, mean, color=MODE_COLORS[mode], marker=MODE_MARKERS[mode], markersize=7,
                linewidth=2, label=MODE_LABELS[mode])
        _error_bars(ax, x, mean, std, MODE_COLORS[mode])
        drawn = True
    return drawn


def _measured_x(summary, exp) -> List[float]:
    rows = summary[(summary["exp"] == exp) & summary["x_value"].notna()]
    return sorted(set(rows["x_value"].astype(float)))


def _held_constant(summary, exp) -> str:
    """Caption of the parameters held fixed in an experiment, read from its summary rows."""
    rows = summary[summary["exp"] == exp]
    parts = []
    ns = sorted(set(rows["n"].dropna().astype(int)))
    if len(ns) == 1:
        parts.append("N = %d" % ns[0])
    if exp == "E2":
        delays = sorted(set(rows["delay_ms"].dropna().astype(float)))
        if len(delays) == 1:
            parts.append("%g ms RTT" % (2 * delays[0]))
    if exp == "E3":
        losses = sorted(set(rows["loss_pct"].dropna().astype(float)))
        if len(losses) == 1:
            parts.append("%g%% loss" % losses[0])
    return ", ".join(parts)


def _save(fig, fig_dir: str, name: str) -> List[str]:
    fig.text(0.99, -0.01, ERRBAR_NOTE, ha="right", va="top", fontsize=8, color=TEXT_SECONDARY)
    paths = []
    for ext in ("png", "pdf"):
        path = os.path.join(fig_dir, "%s.%s" % (name, ext))
        fig.savefig(path, dpi=150, bbox_inches="tight")
        paths.append(path)
    plt.close(fig)
    return paths


def _skip(name: str, reason: str) -> List[str]:
    print("warning: skipping %s: %s" % (name, reason), file=sys.stderr)
    return []


def _has(summary, exp, metric, modes=MODES) -> bool:
    return any(len(_series(summary, exp, m, metric)[0]) for m in modes)


def fig_e1_dist_time(summary, fig_dir) -> List[str]:
    name = "e1_dist_time"
    if not _has(summary, "E1", "dist_time_s"):
        return _skip(name, "no E1 distribution times in summary.csv")
    sized = summary[(summary["exp"] == "E1") & summary["file_size"].notna()]
    if not len(sized):
        return _skip(name, "no file size for E1 in summary.csv (needed for the bounds)")
    params = sized.iloc[0]
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    _plot_modes(ax, summary, "E1", "dist_time_s")
    n_max = int(max(_measured_x(summary, "E1")))
    ns = np.arange(1, n_max + 1)
    curves = [bounds(n, params["file_size"], params["u_s_mbps"], params["u_i_mbps"],
                     params["d_min_mbps"]) for n in ns]
    ax.plot(ns, [c[0] for c in curves], linestyle="--", linewidth=1.5,
            color=MODE_COLORS["cs"], label="Client-server lower bound $D_{cs}$")
    ax.plot(ns, [c[1] for c in curves], linestyle="--", linewidth=1.5,
            color=MODE_COLORS["p2p"], label="P2P lower bound $D_{P2P}$")
    ax.set_xticks(_measured_x(summary, "E1"))
    ax.set_xlabel("Number of leechers N")
    ax.set_ylabel("Distribution time (s)")
    ax.set_title("E1: distribution time vs swarm size (%.0f MiB file)"
                 % (params["file_size"] / 2 ** 20))
    ax.set_ylim(bottom=0)
    ax.legend(frameon=False)
    _style(ax)
    return _save(fig, fig_dir, name)


def fig_e1_seed_share(summary, fig_dir) -> List[str]:
    name = "e1_seed_share"
    if not _has(summary, "E1", "seed_share_pct", modes=["p2p"]):
        return _skip(name, "no E1 p2p seed share in summary.csv")
    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    _plot_modes(ax, summary, "E1", "seed_share_pct", modes=["p2p"])
    ax.set_xticks(_measured_x(summary, "E1"))
    ax.set_xlabel("Number of leechers N")
    ax.set_ylabel("Bytes leechers received from the seed (%)")
    ax.set_title("E1: seed upload share in the P2P swarm")
    ax.set_ylim(0, 105)
    ax.legend(frameon=False)
    _style(ax)
    return _save(fig, fig_dir, name)


def fig_e2_dist_time_retrans(summary, fig_dir) -> List[str]:
    name = "e2_dist_time_retrans"
    if not _has(summary, "E2", "dist_time_s"):
        return _skip(name, "no E2 distribution times in summary.csv")
    fig, (left, right) = plt.subplots(1, 2, figsize=(11, 4.2))
    _plot_modes(left, summary, "E2", "dist_time_s")
    left.set_ylabel("Distribution time (s)")
    left.set_title("Distribution time")
    left.set_ylim(bottom=0)
    if _plot_modes(right, summary, "E2", "retrans_pct"):
        right.set_ylim(bottom=0)
    else:
        print("warning: %s: retrans_pct absent (analyze run with --no-tshark?); "
              "right panel left empty" % name, file=sys.stderr)
        right.text(0.5, 0.5, "retransmissions not computed", ha="center", va="center",
                   transform=right.transAxes, color=TEXT_SECONDARY)
        right.set_yticks([])
    right.set_ylabel("Retransmitted TCP bytes on transit (%)")
    right.set_title("Retransmissions")
    for ax in (left, right):
        ax.set_xticks(_measured_x(summary, "E2"))
        ax.set_xlabel("Transit loss (%, each direction)")
        _style(ax)
    right.set_xlim(left.get_xlim())
    left.legend(frameon=False)
    fig.suptitle("E2: effect of transit packet loss (%s)" % _held_constant(summary, "E2"))
    return _save(fig, fig_dir, name)


def fig_e3_dist_time_vs_rtt(summary, fig_dir) -> List[str]:
    name = "e3_dist_time_vs_rtt"
    if not _has(summary, "E3", "dist_time_s"):
        return _skip(name, "no E3 distribution times in summary.csv")
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    _plot_modes(ax, summary, "E3", "dist_time_s")
    ax.set_xticks(_measured_x(summary, "E3"))
    ax.set_xlabel("Transit round-trip time (ms)")
    ax.set_ylabel("Distribution time (s)")
    ax.set_title("E3: distribution time vs transit RTT (%s)" % _held_constant(summary, "E3"))
    ax.set_ylim(bottom=0)
    ax.legend(frameon=False)
    _style(ax)
    return _save(fig, fig_dir, name)


def fig_e2_subnet_tput(summary, fig_dir) -> List[str]:
    name = "e2_subnet_tput"
    metrics = ["tput_lan_%s_mbps" % lan.lower() for lan in LAN_STYLE]
    if not any(_has(summary, "E2", m) for m in metrics):
        return _skip(name, "no E2 per-subnet throughput in summary.csv")
    losses = _measured_x(summary, "E2")
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2), sharey=True)
    width = 0.8 / len(LAN_STYLE)
    positions = np.arange(len(losses))
    for ax, mode in zip(axes, MODES):
        for i, (lan, (color, hatch)) in enumerate(LAN_STYLE.items()):
            x, mean, std = _series(summary, "E2", mode, "tput_lan_%s_mbps" % lan.lower())
            idx = np.array([losses.index(v) for v in x], dtype=int)
            centers = positions[idx] + (i - 1) * width
            ax.bar(centers, mean, width * 0.92, color=color, hatch=hatch, edgecolor="white",
                   linewidth=0, label="LAN %s (%s)" % (lan, LANS[lan]))
            _error_bars(ax, centers, mean, std, TEXT_SECONDARY, capsize=3)
        ax.set_xticks(positions)
        ax.set_xticklabels(["%g" % v for v in losses])
        ax.set_xlabel("Transit loss (%, each direction)")
        ax.set_title(MODE_LABELS[mode])
        _style(ax)
        ax.grid(False, axis="x")
    axes[0].set_ylabel("Mean leecher throughput (Mbps)")
    axes[0].legend(frameon=False)
    fig.suptitle("E2: per-subnet leecher throughput vs transit loss (LAN C is across the transit link)")
    return _save(fig, fig_dir, name)


FIGURES = [fig_e1_dist_time, fig_e1_seed_share, fig_e2_dist_time_retrans,
           fig_e3_dist_time_vs_rtt, fig_e2_subnet_tput]


def plot_all(results_dir: str, summary_path: Optional[str] = None) -> List[str]:
    """Draw every figure whose data exists; returns the written paths."""
    summary = pd.read_csv(summary_path or os.path.join(results_dir, "summary.csv"))
    fig_dir = os.path.join(results_dir, "figures")
    os.makedirs(fig_dir, exist_ok=True)
    written = []
    for figure in FIGURES:
        written.extend(figure(summary, fig_dir))
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Plot experiment figures from summary.csv.")
    parser.add_argument("--results", default="results", help="results directory")
    args = parser.parse_args(argv)
    summary_path = os.path.join(args.results, "summary.csv")
    if not os.path.isfile(summary_path):
        print("%s not found; run python3 -m experiments.analyze first" % summary_path,
              file=sys.stderr)
        return 1
    written = plot_all(args.results, summary_path)
    print("wrote %d files to %s" % (len(written), os.path.join(args.results, "figures")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
