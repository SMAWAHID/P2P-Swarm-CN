"""experiments.plot draws the spec Section 10.4 figures from a synthetic summary.csv."""
import os

import pandas as pd
import pytest

from experiments import analyze, plot

F = 52428800
ALL_FIGURES = ["e1_dist_time", "e1_seed_share", "e2_dist_time_retrans",
               "e3_dist_time_vs_rtt", "e2_subnet_tput"]


def synthetic_summary(retrans=True, experiments=("E1", "E2", "E3")):
    """Invented, clearly synthetic summary rows: one per (condition, mode)."""
    cells = []
    if "E1" in experiments:
        cells += [("E1", "N%d" % n, n, 0, 0, n, "N") for n in (2, 4, 8, 16)]
    if "E2" in experiments:
        cells += [("E2", "loss%d" % p, 8, 10, p, p, "loss_pct") for p in (0, 2, 5)]
    if "E3" in experiments:
        cells += [("E3", "rtt%d" % (2 * d), 8, d, 0, 2 * d, "rtt_ms") for d in (10, 50, 100)]
    rows = []
    for exp, cond_id, n, delay, loss, x, label in cells:
        for mode in ("cs", "p2p"):
            d_cs, d_p2p = analyze.bounds(n, F)
            row = {"exp": exp, "cond_id": cond_id, "mode": mode, "n_runs": 3, "n_failed": 0,
                   "n": n, "delay_ms": delay, "loss_pct": loss, "x_value": x, "x_label": label,
                   "file_size": F, "u_s_mbps": 20, "u_i_mbps": 5, "d_min_mbps": 100,
                   "transit_rate_mbps": 100, "bound_cs_s": d_cs, "bound_p2p_s": d_p2p}
            for metric in analyze.METRICS:
                row[metric + "_mean"] = 1.0 + x
                row[metric + "_std"] = 0.1
            row["dist_time_s_mean"] = (d_cs if mode == "cs" else d_p2p) * 1.1 + loss + delay
            row["seed_share_pct_mean"] = 100.0 if mode == "cs" else 100.0 / n
            if not retrans:
                row["retrans_pct_mean"] = float("nan")
                row["retrans_pct_std"] = float("nan")
            rows.append(row)
    return pd.DataFrame(rows)


def write_summary(results_dir, frame):
    os.makedirs(str(results_dir), exist_ok=True)
    frame.to_csv(os.path.join(str(results_dir), "summary.csv"), index=False)


def figure_files(results_dir):
    return sorted(os.listdir(os.path.join(str(results_dir), "figures")))


def test_all_figures_png_and_pdf(tmp_path):
    write_summary(tmp_path, synthetic_summary())
    assert plot.main(["--results", str(tmp_path)]) == 0
    expected = sorted(name + ext for name in ALL_FIGURES for ext in (".pdf", ".png"))
    assert figure_files(tmp_path) == expected
    for name in expected:
        path = os.path.join(str(tmp_path), "figures", name)
        with open(path, "rb") as f:
            magic = f.read(8)
        assert magic.startswith(b"\x89PNG" if name.endswith(".png") else b"%PDF")
        assert os.path.getsize(path) > 5000


def test_missing_experiments_are_skipped_with_warning(tmp_path, capsys):
    write_summary(tmp_path, synthetic_summary(experiments=("E1",)))
    written = plot.plot_all(str(tmp_path))
    assert sorted(os.path.basename(p) for p in written) == sorted(
        n + e for n in ("e1_dist_time", "e1_seed_share") for e in (".png", ".pdf"))
    err = capsys.readouterr().err
    for name in ("e2_dist_time_retrans", "e3_dist_time_vs_rtt", "e2_subnet_tput"):
        assert "skipping %s" % name in err


def test_retrans_absent_still_draws_e2_with_warning(tmp_path, capsys):
    write_summary(tmp_path, synthetic_summary(retrans=False))
    written = [os.path.basename(p) for p in plot.plot_all(str(tmp_path))]
    assert "e2_dist_time_retrans.png" in written
    assert "retrans_pct absent" in capsys.readouterr().err


def test_single_run_cells_and_empty_cells(tmp_path):
    frame = synthetic_summary()
    frame["dist_time_s_std"] = float("nan")                       # one run per cell
    frame.loc[frame["cond_id"] == "N16", "dist_time_s_mean"] = float("nan")  # all runs failed
    write_summary(tmp_path, frame)
    assert len(plot.plot_all(str(tmp_path))) == 10


def test_held_constant_caption_comes_from_the_data():
    frame = synthetic_summary()
    assert plot._held_constant(frame, "E2") == "N = 8, 20 ms RTT"
    assert plot._held_constant(frame, "E3") == "N = 8, 0% loss"


def test_missing_summary_is_an_error(tmp_path, capsys):
    assert plot.main(["--results", str(tmp_path)]) == 1
    assert "summary.csv not found" in capsys.readouterr().err
