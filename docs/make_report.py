#!/usr/bin/env python3
"""Generate the technical report (docs/report.docx) from the measured data.

Usage (from the repository root)::

    python docs/make_report.py [--results results] [--out docs/report.docx]
                               [--demo-log results/demo/demo_<ts>.log]
                               [--tests-count N | --tests-file collect.txt]
                               [--prefix-run results/first_design/E1/N16/p2p/run1]

Every number in the results, discussion and demo text is computed here from
files, never typed by hand:

* ``<results>/summary.csv``, ``results.csv``, ``summary_table.md`` and
  ``figures/*.png`` (written by ``experiments.analyze`` / ``experiments.plot``);
* ``<results>/raw/.../meta.json`` and the JSON-lines logs (platform, launch
  spread, load, VM-pause gaps);
* ``results/evidence/*.txt`` (routing tables, traceroute), ``pcaps/*.txt``;
* the newest ``results/demo/demo_*.log`` and its ``demo_results.json``;
* ``docs/screenshots/README.md`` (capture-figure captions);
* the constants in ``common/`` and ``experiments/conditions.py``.

Sentences that interpret a trend are chosen from the sign and size of the
computed effect, so the text cannot contradict the data. A missing input
removes the sentence or figure that needs it instead of inventing a value.
The title page states which results directory and how many runs the build
used, and flags a build that does not hold the full matrix.

Needs python-docx (1.x); Pillow is optional (used to trim the title line of
the capture figures). Runs on Python 3.8+. Only the standard library is used
for the data (csv, json), so pandas is not needed.
"""
import argparse
import csv
import datetime
import glob
import json
import math
import os
import re
import shutil
import statistics
import sys
import tempfile
from collections import Counter, OrderedDict, defaultdict
from typing import Dict, List, Optional, Tuple

sys.dont_write_bytecode = True  # importing common/ and experiments/ leaves no .pyc behind
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from docx import Document  # noqa: E402
from docx.enum.section import WD_SECTION  # noqa: E402,F401
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK  # noqa: E402,F401
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Cm, Pt, RGBColor  # noqa: E402

from common import addressing  # noqa: E402
from common import protocol  # noqa: E402
from experiments import conditions as cond_mod  # noqa: E402

try:  # optional: trims the title line baked into the capture figures
    from PIL import Image  # type: ignore
except Exception:  # pragma: no cover
    Image = None

# --------------------------------------------------------------------------
# constants that describe the design (configuration, not measurements)

TEAM = [("Syed Mawahid", "24K-1041"), ("Naheel Muhammad", "24K-0830"),
        ("Muhammad Sohaib", "24K-0577")]
CONTRIBUTIONS = {
    "Syed Mawahid": "F1 manifest, F2 tracker, F9 client-server baseline, F10 churn handling; "
                    "Mininet topology, routing and tc setup; experiment harness",
    "Naheel Muhammad": "F3 handshake and bitfield, F4 parallel downloader, F7 uploader and "
                       "HAVE; packet captures and Wireshark dissector",
    "Muhammad Sohaib": "F5 rarest-first piece selection, F6 verification and banning, "
                       "F8 reassembly; metrics analysis and plots",
}
SECTION = "BCS-5D"
# Plain-English descriptions of the tests in tests/test_local_swarm.py; a test not
# listed here falls back to its function name.
SWARM_TEST_TEXT = {
    "test_swarm_distributes_file_and_leechers_trade":
        "a swarm whose seed accepts one connection, so leechers must trade with each other",
    "test_swarm_short_last_piece_default_options": "a file whose last piece is short",
    "test_corrupt_peer_is_banned_and_outputs_stay_correct":
        "a corrupting seed that must be banned without damaging any output",
    "test_seed_leaves_after_one_copy_and_leechers_finish":
        "a seed that leaves after uploading one copy",
    "test_peer_nobody_can_dial_still_uploads":
        "a leecher that accepts no connections but still uploads by dialling out",
}
NUM_WORD = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight"}
MSS = 1448                   # TCP payload of a full-size segment with timestamps
WIRE_FRAME = 1514            # Ethernet frame carrying it (tbf counts L2 bytes)
MATHIS_C = math.sqrt(1.5)    # Mathis et al. constant (about 1.22)
PAUSE_GAP_S = 1.5            # silence in every log that marks a VM pause
MODE_LABEL = {"cs": "CS", "p2p": "P2P"}
EXP_TITLE = {"E1": "E1 Scaling", "E2": "E2 Transit loss", "E3": "E3 Transit delay"}
TEXT_W = 17.4                # usable text width in cm (A4, 1.8 cm side margins)
ACCENT = RGBColor(0x1F, 0x38, 0x64)
GREY = "F2F2F2"

REFS = OrderedDict([
    ("kr", "J. F. Kurose and K. W. Ross, Computer Networking: A Top-Down Approach, 9th ed., "
           "Pearson. Section 2.5, Peer-to-Peer File Distribution."),
    ("cohen", "B. Cohen, \"Incentives Build Robustness in BitTorrent,\" Workshop on Economics "
              "of Peer-to-Peer Systems, Berkeley, 2003."),
    ("bep3", "B. Cohen, \"BEP 3: The BitTorrent Protocol Specification,\" bittorrent.org."),
    ("mathis", "M. Mathis, J. Semke, J. Mahdavi and T. Ott, \"The Macroscopic Behavior of the "
               "TCP Congestion Avoidance Algorithm,\" ACM SIGCOMM Computer Communication "
               "Review, 27(3), 1997."),
    ("mininet", "B. Lantz, B. Heller and N. McKeown, \"A Network in a Laptop: Rapid Prototyping "
                "for Software-Defined Networks,\" ACM HotNets, 2010; Mininet documentation, "
                "mininet.org."),
    ("netem", "tc-netem(8), Linux manual page (iproute2): network emulator queueing discipline."),
    ("tbf", "tc-tbf(8), Linux manual page (iproute2): token bucket filter."),
    ("py", "Python documentation: asyncio (Asynchronous I/O), docs.python.org; Flask "
           "documentation, flask.palletsprojects.com."),
    ("ws", "Wireshark User's Guide and tshark(1) manual, wireshark.org."),
    ("spec", "CS3001 Computer Networks, Fall 2026, Project Specification, Project 1, "
             "FAST-NUCES Karachi."),
])


def cite(*keys):
    # type: (*str) -> str
    nums = [list(REFS).index(k) + 1 for k in keys]
    return "[" + ", ".join(str(n) for n in nums) + "]"


# --------------------------------------------------------------------------
# small numeric helpers

def num(v):
    # type: (object) -> Optional[float]
    """A finite float from a CSV cell, or None."""
    if v is None:
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        f = float(v)
        return f if math.isfinite(f) else None
    s = str(v).strip()
    if s == "" or s.lower() in ("nan", "none", "n/a"):
        return None
    if s.lower() in ("true", "false"):
        return 1.0 if s.lower() == "true" else 0.0
    try:
        f = float(s)
    except ValueError:
        return None
    return f if math.isfinite(f) else None


def truthy(v):
    # type: (object) -> bool
    return str(v).strip().lower() in ("true", "1", "1.0", "yes")


def f(x, nd=1):
    # type: (Optional[float], int) -> str
    return "n/a" if x is None else "{:.{}f}".format(x, nd)


def pm(mean, std, nd=1):
    # type: (Optional[float], Optional[float], int) -> str
    if mean is None:
        return "–"
    if std is None:
        return f(mean, nd)
    return "{} ± {}".format(f(mean, nd), f(std, nd))


def pct_change(a, b):
    # type: (Optional[float], Optional[float]) -> Optional[float]
    if a is None or b is None or a == 0:
        return None
    return (b - a) / a * 100.0


def signed(x, nd=1):
    # type: (float, int) -> str
    return "{:+.{}f}".format(x, nd)


def mathis_mbps(rtt_s, p):
    # type: (float, float) -> float
    return MATHIS_C * MSS * 8 / (rtt_s * math.sqrt(p)) / 1e6


def linfit(xs, ys):
    # type: (List[float], List[float]) -> Tuple[float, float, float]
    """Least-squares slope, intercept and R^2."""
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    slope = sxy / sxx
    icpt = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (icpt + slope * x)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 1.0
    return slope, icpt, r2


def span_txt(vals, nd=2):
    # type: (List[float], int) -> str
    """'a to b' for a range of values, a single value when they agree, 'n/a' when empty."""
    if not vals:
        return "n/a"
    lo, hi = f(min(vals), nd), f(max(vals), nd)
    return lo if lo == hi else "%s to %s" % (lo, hi)


def human_list(items):
    # type: (List[str]) -> str
    items = list(items)
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


# --------------------------------------------------------------------------
# data loading

class Data(object):
    """Everything the report reads, with the derived quantities it states."""

    def __init__(self, args):
        self.args = args
        self.results_dir = args.results
        self.summary = {}  # (exp, cond, mode) -> row of floats/strings
        self.rows = []     # results.csv rows
        self.cells = OrderedDict()  # (exp, cond, mode) -> {"total","included","ok_files"...}
        self.warnings = []  # type: List[str]
        self.cond_by_id = {(c["exp"], c["cond_id"]): c for c in cond_mod.get_conditions("all")}
        self._load_summary()
        self._load_results()
        self._check_summary_table()
        self.expected_cells = [(c["exp"], c["cond_id"], m)
                               for c in cond_mod.get_conditions("all") for m in cond_mod.MODES]
        self.metas = self._load_metas()
        self.file_size = self._const("file_size", 52428800)
        self.u_s = self._const("u_s_mbps", addressing.UPLOAD_MBPS["seed"])
        self.u_i = self._const("u_i_mbps", addressing.UPLOAD_MBPS["leecher"])
        self.d_min = self._const("d_min_mbps", addressing.DOWNLOAD_MBPS)
        self.F = self.file_size * 8.0

    # -- loading ------------------------------------------------------------

    def _path(self, name):
        return os.path.join(self.results_dir, name)

    def _load_summary(self):
        p = self._path("summary.csv")
        if not os.path.isfile(p):
            raise SystemExit("missing %s (run python3 -m experiments.analyze first)" % p)
        with open(p, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                self.summary[(r["exp"], r["cond_id"], r["mode"])] = r

    def _load_results(self):
        p = self._path("results.csv")
        if not os.path.isfile(p):
            raise SystemExit("missing %s" % p)
        with open(p, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.rows = []
        for r in rows:
            if ((r.get("exp"), r.get("cond_id")) not in self.cond_by_id
                    or r.get("mode") not in cond_mod.MODES
                    or not re.match(r"^[0-9]{1,4}$", str(r.get("run", "")))):
                self.warnings.append("results.csv row for unknown cell %s/%s/%s/%s ignored" % (
                    r.get("exp"), r.get("cond_id"), r.get("mode"), r.get("run")))
                continue
            self.rows.append(r)
        for r in self.rows:
            key = (r["exp"], r["cond_id"], r["mode"])
            c = self.cells.setdefault(key, {"total": 0, "included": 0, "files_ok": 0,
                                            "hash_failures": 0.0, "failed": []})
            c["total"] += 1
            if truthy(r.get("included")):
                c["included"] += 1
                if truthy(r.get("all_files_ok")):
                    c["files_ok"] += 1
                c["hash_failures"] += num(r.get("hash_failures")) or 0.0
            else:
                c["failed"].append("run%s (%s)" % (r.get("run"), r.get("status")))

    def _check_summary_table(self):
        """Cross-check the Runs column of summary_table.md against results.csv."""
        p = self._path("summary_table.md")
        if not os.path.isfile(p):
            self.warnings.append("summary_table.md missing")
            return
        exp = None
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"^##\s+(E\d)\b", line)
                if m:
                    exp = m.group(1)
                    continue
                cols = [c.strip() for c in line.strip().strip("|").split("|")]
                if exp and len(cols) > 4 and re.match(r"^\d+/\d+$", cols[3]):
                    key = (exp, cols[0], cols[2])
                    c = self.cells.get(key)
                    mine = "%d/%d" % (c["included"], c["total"]) if c else "0/0"
                    if mine != cols[3]:
                        self.warnings.append("summary_table.md says %s runs %s, results.csv %s"
                                             % (key, cols[3], mine))

    def _load_metas(self):
        metas = {}
        for r in self.rows:
            d = self.run_dir(r)
            if d is None:
                self.warnings.append("results.csv row with unknown cell %s/%s/%s/%s skipped" % (
                    r.get("exp"), r.get("cond_id"), r.get("mode"), r.get("run")))
                continue
            mp = os.path.join(d, "meta.json")
            if os.path.isfile(mp) and not os.path.islink(mp):
                try:
                    with open(mp, encoding="utf-8") as fh:
                        metas[d] = json.load(fh)
                except (OSError, ValueError):
                    pass
        return metas

    def run_dir(self, r):
        """<results>/raw/<exp>/<cond>/<mode>/run<k>, or None unless every part is a known
        condition, mode and a plain run number (results.csv is input, so its fields must
        not be able to point outside the results tree)."""
        exp, cond, mode, run = (str(r.get(x, "")) for x in ("exp", "cond_id", "mode", "run"))
        if ((exp, cond) not in self.cond_by_id or mode not in cond_mod.MODES
                or not re.match(r"^[0-9]{1,4}$", run)):
            return None
        return os.path.join(self.results_dir, "raw", exp, cond, mode, "run" + run)

    def _const(self, col, default):
        for r in self.summary.values():
            v = num(r.get(col))
            if v is not None:
                return v
        return float(default)

    # -- accessors ----------------------------------------------------------

    def get(self, exp, cond, mode, metric):
        # type: (str, str, str, str) -> Tuple[Optional[float], Optional[float]]
        r = self.summary.get((exp, cond, mode))
        if r is None:
            return None, None
        return num(r.get(metric + "_mean")), num(r.get(metric + "_std"))

    def mean(self, exp, cond, mode, metric):
        return self.get(exp, cond, mode, metric)[0]

    def bound(self, n, mode):
        n = float(n)
        if mode == "cs":
            return max(n * self.F / (self.u_s * 1e6), self.F / (self.d_min * 1e6))
        return max(self.F / (self.u_s * 1e6), self.F / (self.d_min * 1e6),
                   n * self.F / ((self.u_s + n * self.u_i) * 1e6))

    def n_of(self, exp, cond):
        return int(self.cond_by_id[(exp, cond)]["n"])

    def conds(self, exp):
        return [c["cond_id"] for c in cond_mod.get_conditions(exp)]

    # -- run counts ---------------------------------------------------------

    @property
    def n_runs(self):
        return len(self.rows)

    @property
    def n_included(self):
        return sum(c["included"] for c in self.cells.values())

    def failed_runs(self):
        out = []
        for (e, c, m), v in self.cells.items():
            for fr in v["failed"]:
                out.append("%s %s %s %s" % (e, c, MODE_LABEL.get(m, m), fr))
        return out

    def expected_runs(self):
        return len(self.expected_cells) * self.args.runs_per_cell

    def is_complete(self):
        return all(self.cells.get(k, {}).get("included", 0) >= self.args.runs_per_cell
                   for k in self.expected_cells)

    def runs_per_cell_counts(self):
        return Counter(v["included"] for k, v in self.cells.items())

    # -- metadata summaries -------------------------------------------------

    def meta_values(self, key):
        return [m.get(key) for m in self.metas.values() if m.get(key) is not None]

    def common_meta(self, key):
        vals = [str(v) for v in self.meta_values(key)]
        return Counter(vals).most_common(1)[0][0] if vals else None


# --------------------------------------------------------------------------
# log-derived measurements

def read_jsonl_ts(path):
    """(ts, node, event, record) for each well-formed line of a JSON-lines log."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict) and isinstance(e.get("ts"), (int, float)):
                    out.append(e)
    except OSError:
        pass
    return out


def pause_run_dirs(data):
    # type: (Data) -> List[str]
    """Included E1 P2P runs with N >= 8, the ones dense enough in log events."""
    out = []
    for r in data.rows:
        if r["mode"] != "p2p" or r["exp"] != "E1" or not truthy(r.get("included")):
            continue
        if (num(r.get("n")) or 0) < 8:
            continue
        d = data.run_dir(r)
        if d is not None:
            out.append(d)
    return out


def pause_gaps(run_dirs):
    # type: (List[str]) -> Optional[Dict]
    """Silences of >= PAUSE_GAP_S in every log of the given P2P runs.

    With 8 or more leechers the swarm logs several events per second, so a
    stretch in which no process logs anything is the whole VM stopping, not a
    slow connection. Returns the gaps, their spacing and their share of the
    distribution time, or None when there is nothing to analyse.
    """
    gaps, spacings, total_gap, total_dist, runs = [], [], 0.0, 0.0, 0
    for d in run_dirs:
        mp = os.path.join(d, "meta.json")
        if not os.path.isfile(mp) or os.path.islink(mp):
            continue
        try:
            with open(mp, encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        leechers = set(meta.get("leechers", {}))
        events = []
        for p in glob.glob(os.path.join(d, "*.jsonl")):
            if os.path.islink(p):
                continue
            events.extend(read_jsonl_ts(p))
        mine = [e for e in events if e.get("node") in leechers]
        starts = [e["ts"] for e in mine if e.get("event") == "start"]
        ends = [e["ts"] for e in mine if e.get("event") == "complete"]
        if not starts or not ends:
            continue
        t0, t1 = min(starts), max(ends)
        ts = sorted(e["ts"] for e in events if t0 <= e["ts"] <= t1)
        run_gaps = [(a, b - a) for a, b in zip(ts, ts[1:]) if b - a >= PAUSE_GAP_S]
        runs += 1
        total_dist += t1 - t0
        for _, g in run_gaps:
            gaps.append(g)
            total_gap += g
        for (a1, _), (a2, _) in zip(run_gaps, run_gaps[1:]):
            spacings.append(a2 - a1)
    if runs == 0:
        return None
    return {
        "runs": runs, "gaps": gaps, "spacings": spacings,
        "frac": total_gap / total_dist if total_dist > 0 else None,
        "median_gap": statistics.median(gaps) if gaps else None,
        "min_gap": min(gaps) if gaps else None, "max_gap": max(gaps) if gaps else None,
        "median_spacing": statistics.median(spacings) if spacings else None,
    }


def e1_pause_scan(data):
    # type: (Data) -> Optional[Dict]
    """VM pauses in every E1 run whose logs are dense enough to show one.

    P2P runs log every piece sent and received, so they qualify at any N. CS
    clients log one progress line per MiB, which is dense enough only while a
    client's fair share of the seed, u_s/N, is at least u_i (N <= 4 here); at
    larger N an ordinary gap between progress lines can exceed PAUSE_GAP_S.
    Returns {N: {mode: (runs scanned, runs with a pause, gaps, mean paused s per
    run)}} plus the overall gap list, or None when no run qualifies.
    """
    by_n = OrderedDict()  # type: Dict
    all_gaps = []  # type: List[float]
    for c in data.conds("E1"):
        n = data.n_of("E1", c)
        for mode in cond_mod.MODES:
            if mode == "cs" and data.u_s / n < data.u_i:
                continue
            dirs = [data.run_dir(r) for r in data.rows
                    if r["exp"] == "E1" and r["cond_id"] == c and r["mode"] == mode
                    and truthy(r.get("included"))]
            dirs = [d for d in dirs if d is not None]
            scanned, hit, gaps, paused = 0, 0, [], 0.0
            for d in dirs:
                z = pause_gaps([d])
                if z is None:
                    continue
                scanned += 1
                if z["gaps"]:
                    hit += 1
                    gaps += z["gaps"]
                    paused += sum(z["gaps"])
            if scanned:
                by_n.setdefault(n, OrderedDict())[mode] = (scanned, hit, gaps, paused / scanned)
                all_gaps += gaps
    if not by_n:
        return None
    return {"by_n": by_n, "gaps": all_gaps}


def seed_useful_mbps(run_dir, mode):
    # type: (str, str) -> Optional[float]
    """Seed upload rate in Mbit/s from seed.jsonl.

    P2P: PIECE bytes sent after the first piece_sent, over the time from the first
    to the last piece_sent (each event marks the end of one piece). CS: bytes of
    all finished HTTP requests over first request_start to last request_end.
    """
    path = os.path.join(run_dir, "seed.jsonl")
    if os.path.islink(path):
        return None
    ev = read_jsonl_ts(path)
    if mode == "p2p":
        ps = [e for e in ev if e.get("event") == "piece_sent"
              and isinstance(e.get("bytes"), (int, float))]
        if len(ps) < 2:
            return None
        ps.sort(key=lambda e: e["ts"])
        span = ps[-1]["ts"] - ps[0]["ts"]
        nbytes = sum(e["bytes"] for e in ps[1:])
    else:
        st = [e["ts"] for e in ev if e.get("event") == "request_start"]
        en = [e for e in ev if e.get("event") == "request_end"
              and isinstance(e.get("bytes"), (int, float))]
        if not st or not en:
            return None
        span = max(e["ts"] for e in en) - min(st)
        nbytes = sum(e["bytes"] for e in en)
    rate = nbytes * 8 / span / 1e6 if span > 0 else None
    return rate if rate is not None and math.isfinite(rate) else None


def seed_rates(data):
    # type: (Data) -> Dict
    """{(mode, N): mean seed rate over the included E1 runs of that cell}."""
    out = {}
    for c in data.conds("E1"):
        n = data.n_of("E1", c)
        for mode in cond_mod.MODES:
            vals = []
            for r in data.rows:
                if (r["exp"], r["cond_id"], r["mode"]) != ("E1", c, mode) or \
                        not truthy(r.get("included")):
                    continue
                d = data.run_dir(r)
                v = seed_useful_mbps(d, mode) if d else None
                if v is not None:
                    vals.append(v)
            if vals:
                out[(mode, n)] = sum(vals) / len(vals)
    return out


def prefix_run(path):
    """Distribution time and smallest uploader of the first-design development run."""
    mp = os.path.join(path, "meta.json")
    if not os.path.isfile(mp):
        return None
    try:
        with open(mp, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return None
    leechers = meta.get("leechers", {})
    ip_to_name = {ip: n for n, ip in leechers.items()}
    starts, ends, recv_from = [], [], Counter()
    for name in leechers:
        for e in read_jsonl_ts(os.path.join(path, "%s.jsonl" % name)):
            if e.get("event") == "start":
                starts.append(e["ts"])
            elif e.get("event") == "complete":
                ends.append(e["ts"])
                for ip, b in (e.get("bytes_by_source_ip") or {}).items():
                    if isinstance(b, (int, float)):
                        recv_from[ip] += b
    if len(ends) != len(leechers) or not starts:
        return None
    uploads = {n: recv_from.get(ip, 0) for ip, n in ip_to_name.items()}
    low = min(uploads, key=lambda n: (uploads[n], n))
    return {"n": int(meta.get("n", len(leechers))), "dist": max(ends) - min(starts),
            "low_name": low, "low_bytes": uploads[low],
            "zero": sorted(n for n, b in uploads.items() if b == 0)}


def parse_demo(log_path):
    """Numbers of the live demo from its transcript (and demo_results.json)."""
    if not log_path or not os.path.isfile(log_path):
        return None
    with open(log_path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    d = {"log": log_path}
    jpath = os.path.join(log_path[:-4], "demo_results.json") if log_path.endswith(".log") else None
    if jpath and os.path.isfile(jpath):
        try:
            with open(jpath, encoding="utf-8") as fh:
                d["json"] = json.load(fh)
        except (OSError, ValueError):
            pass
    pats = {
        "corrupt": r"(\w+) sent (\d+) PIECEs, (\d+) of them corrupted",
        "integrity": r"result: (\d+) hash_fail, (\d+) ban, (\d+) corrupt output files",
        "seed_exit": r"seed exited at t=\s*([\d.]+) s: \{'reason': '(\w+)', 'uploaded': (\d+), "
                     r"'pieces_confirmed': (\d+)\}",
        "kill": r"SIGKILL -> (.+?) \(pieces held: (.+?)\); survivors jointly hold all (\d+) pieces",
        "expired": r"both victims expired ([\d.]+) s after the kill",
        "survivors": r"survivors (.+?): all complete, ok=true \(distribution time ([\d.]+) s\)",
        "sha": r"(\d+) outputs, (\d+) mismatches",
        "cs": r"client-server\s+([\d.]+) s\s+([\d.]+) s\s+([\d.]+)",
        "p2p": r"p2p \(step 4\)\s+([\d.]+) s\s+([\d.]+) s\s+([\d.]+)",
        "expiry": r"expiry (\d+) s",
        "integrity_verdict": r"integrity: .*-> (PASS|FAIL)",
        "churn_verdict": r"churn: .*-> (PASS|FAIL)",
        "n_leechers": r"Start (\d+) leechers across",
    }
    for k, p in pats.items():
        m = re.search(p, text)
        if m:
            d[k] = m.groups()
    m = re.search(r"demo_(\d{8})_(\d{6})", os.path.basename(log_path))
    d["stamp"] = ("%s-%s-%s %s:%s" % (m.group(1)[:4], m.group(1)[4:6], m.group(1)[6:],
                                      m.group(2)[:2], m.group(2)[2:4])) if m else None
    return d


def screenshot_captions(readme):
    """Figure file -> (capture, filter, what is marked) from docs/screenshots/README.md."""
    out = {}
    if not os.path.isfile(readme):
        return out
    with open(readme, encoding="utf-8") as fh:
        for line in fh:
            cols = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
            if len(cols) == 4 and cols[0].startswith("`") and cols[0].endswith(".png`"):
                name = cols[0].strip("`")
                out[name] = tuple(c.replace("\\|", "|").replace("`", "") for c in cols[1:])
    return out


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def count_tests(args):
    """(count, how it was obtained)."""
    if args.tests_count is not None:
        return args.tests_count, "collected"
    if args.tests_file and os.path.isfile(args.tests_file):
        txt = read_text(args.tests_file) or ""
        m = re.search(r"(\d+) tests? collected", txt)
        if m:
            return int(m.group(1)), "collected"
    n = 0
    for p in glob.glob(os.path.join(REPO, "tests", "test_*.py")):
        n += len(re.findall(r"^\s*def test_", read_text(p) or "", re.M))
    return n, "functions"


def module_lines():
    groups = OrderedDict([
        ("common/", "frame codec, manifest, JSON-lines logger, addressing plan"),
        ("tracker/", "Flask tracker: /announce, /scrape, /debug/state, expiry reaper"),
        ("peer/", "asyncio peer, piece picker, storage and verification"),
        ("baseline/", "client-server HTTP server and client"),
        ("topo/", "Mininet topology, netem helpers, routing evidence"),
        ("experiments/", "harness, conditions, analysis, plots"),
        ("evidence/", "capture script, Wireshark Lua dissector"),
        ("demo/", "scripted 8-step live demo"),
        ("tests/", "pytest suite (runs without Mininet)"),
    ])
    out = []
    for g, role in groups.items():
        files = [p for ext in ("*.py", "*.lua", "*.sh")
                 for p in glob.glob(os.path.join(REPO, g, ext))]
        lines = 0
        for p in files:
            lines += sum(1 for ln in (read_text(p) or "").splitlines() if ln.strip())
        out.append((g, len(files), lines, role))
    return out


# --------------------------------------------------------------------------
# docx helpers

class Doc(object):
    def __init__(self):
        self.doc = Document()
        self.fig_n = 0
        self.tab_n = 0
        self.tmp = tempfile.mkdtemp(prefix="report_img_")
        self._setup()

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _setup(self):
        d = self.doc
        sec = d.sections[0]
        sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
        for side in ("left_margin", "right_margin"):
            setattr(sec, side, Cm(1.8))
        sec.top_margin, sec.bottom_margin = Cm(1.6), Cm(1.6)
        sec.header_distance, sec.footer_distance = Cm(0.9), Cm(0.9)
        zoom = d.settings.element.find(qn("w:zoom"))
        if zoom is not None and zoom.get(qn("w:percent")) is None:
            zoom.set(qn("w:percent"), "100")  # the default template omits a required attribute
        st = d.styles
        normal = st["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(11)
        normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
        normal.paragraph_format.space_after = Pt(3)
        normal.paragraph_format.space_before = Pt(0)
        normal.paragraph_format.line_spacing = 1.0
        for name, size, before, after in (("Heading 1", 13, 8, 2), ("Heading 2", 11.5, 5, 2),
                                          ("Title", 18, 0, 2)):
            s = st[name]
            s.font.name = "Calibri"
            s.font.size = Pt(size)
            s.font.bold = True
            s.font.color.rgb = ACCENT
            s.font.italic = False
            rpr = s.element.get_or_add_rPr()
            rpr.get_or_add_rFonts()
            for att in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
                rpr.rFonts.attrib.pop(qn(att), None)
            rpr.rFonts.set(qn("w:ascii"), "Calibri")
            rpr.rFonts.set(qn("w:hAnsi"), "Calibri")
            s.paragraph_format.space_before = Pt(before)
            s.paragraph_format.space_after = Pt(after)
        # Title style has a bottom border in the default template; keep it simple.
        tpPr = st["Title"].element.get_or_add_pPr()
        for b in tpPr.findall(qn("w:pBdr")):
            tpPr.remove(b)
        lb = st["List Bullet"]
        lb.font.size = Pt(11)
        lb.paragraph_format.space_after = Pt(2)
        cap = st["Caption"]
        cap.font.size = Pt(9)
        cap.font.italic = False
        cap.font.bold = False
        cap.font.color.rgb = RGBColor(0x26, 0x26, 0x26)
        cap.paragraph_format.space_after = Pt(8)
        cap.paragraph_format.space_before = Pt(2)

    # -- header / footer ----------------------------------------------------

    def header_footer(self, left_text):
        sec = self.doc.sections[0]
        hp = sec.header.paragraphs[0]
        r = hp.add_run(left_text)
        r.font.size = Pt(8.5)
        r.font.color.rgb = RGBColor(0x59, 0x59, 0x59)
        fp = sec.footer.paragraphs[0]
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for part in ("Page ", ("PAGE",), " of ", ("NUMPAGES",)):
            if isinstance(part, tuple):
                self._field(fp, part[0])
            else:
                rr = fp.add_run(part)
                rr.font.size = Pt(8.5)

    @staticmethod
    def _field(p, instr):
        def run_with(el):
            r = p.add_run()
            r.font.size = Pt(8.5)
            r._r.append(el)
            return r
        b = OxmlElement("w:fldChar")
        b.set(qn("w:fldCharType"), "begin")
        run_with(b)
        it = OxmlElement("w:instrText")
        it.set(qn("xml:space"), "preserve")
        it.text = " %s " % instr
        run_with(it)
        s = OxmlElement("w:fldChar")
        s.set(qn("w:fldCharType"), "separate")
        run_with(s)
        r = p.add_run("1")
        r.font.size = Pt(8.5)
        e = OxmlElement("w:fldChar")
        e.set(qn("w:fldCharType"), "end")
        run_with(e)

    # -- text ---------------------------------------------------------------

    _TOK = re.compile(r"(\*\*.+?\*\*|`[^`]+`|_\{[^}]+\}|\^\{[^}]+\}|//.+?//)")

    def rich(self, p, text, size=None, color=None):
        """Mini markup: **bold**, //italic//, `code`, _{subscript}, ^{superscript}."""
        for tok in self._TOK.split(text):
            if not tok:
                continue
            if tok.startswith("**") and tok.endswith("**"):
                r = p.add_run(tok[2:-2])
                r.bold = True
            elif tok.startswith("//") and tok.endswith("//"):
                r = p.add_run(tok[2:-2])
                r.italic = True
            elif tok.startswith("`"):
                r = p.add_run(tok[1:-1])
                r.font.name = "Consolas"
                r._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:hAnsi"), "Consolas")
                r.font.size = Pt((size or 11) - 1.5)
            elif tok.startswith("_{"):
                r = p.add_run(tok[2:-1])
                r.font.subscript = True
            elif tok.startswith("^{"):
                r = p.add_run(tok[2:-1])
                r.font.superscript = True
            else:
                r = p.add_run(tok)
            if size and not tok.startswith("`"):
                r.font.size = Pt(size)
            if color is not None:
                r.font.color.rgb = color
        return p

    def para(self, text, size=None, align=None, after=None, color=None, keep=False):
        p = self.doc.add_paragraph()
        self.rich(p, text, size=size, color=color)
        if align == "center":
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif align == "justify":
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        if after is not None:
            p.paragraph_format.space_after = Pt(after)
        if keep:
            p.paragraph_format.keep_with_next = True
        return p

    def body(self, text):
        """Justified body paragraph; empty text is skipped."""
        text = text.strip()
        if text:
            return self.para(text, align="justify")
        return None

    def bullets(self, items, size=None):
        for it in items:
            if not it:
                continue
            p = self.doc.add_paragraph(style="List Bullet")
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            self.rich(p, it, size=size)

    def h1(self, text):
        return self.doc.add_heading(text, level=1)

    def h2(self, text):
        return self.doc.add_heading(text, level=2)

    def code(self, lines, size=8):
        p = self.doc.add_paragraph()
        pPr = p._p.get_or_add_pPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), GREY)
        pPr.append(shd)
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.left_indent = Cm(0.2)
        for i, ln in enumerate(lines):
            r = p.add_run(ln)
            r.font.name = "Consolas"
            r._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:hAnsi"), "Consolas")
            r.font.size = Pt(size)
            if i < len(lines) - 1:
                r.add_break()
        return p

    def equation(self, text):
        p = self.para(text, align="center", after=3)
        for r in p.runs:
            if not r.font.subscript:
                r.italic = True
        return p

    # -- captions, figures, tables -----------------------------------------

    def next_fig(self):
        self.fig_n += 1
        return self.fig_n

    def next_tab(self):
        self.tab_n += 1
        return self.tab_n

    def caption(self, label, text, keep=False):
        p = self.doc.add_paragraph(style="Caption")
        r = p.add_run(label + " ")
        r.bold = True
        self.rich(p, text, size=9)
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        if keep:
            p.paragraph_format.keep_with_next = True
        return p

    def figure(self, path, width_cm, text, crop_title=False):
        n = self.next_fig()
        src = self._crop(path) if crop_title else path
        self.doc.add_picture(src, width=Cm(width_cm))
        pic = self.doc.paragraphs[-1]
        pic.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pic.paragraph_format.keep_with_next = True
        pic.paragraph_format.space_after = Pt(0)
        self.caption("Figure %d." % n, text)
        return n

    def figure_pair(self, paths, text, width_cm=7.6):
        n = self.next_fig()
        t = self.doc.add_table(rows=1, cols=len(paths))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        self._no_borders(t)
        for i, pth in enumerate(paths):
            c = t.rows[0].cells[i]
            c.width = Cm(TEXT_W / len(paths))
            pp = c.paragraphs[0]
            pp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            pp.paragraph_format.space_after = Pt(0)
            pp.paragraph_format.keep_with_next = True
            pp.add_run().add_picture(pth, width=Cm(width_cm))
        self.caption("Figure %d." % n, text)
        return n

    def _crop(self, path):
        """Drop the first text line (the figure's own 'Figure k.' title)."""
        if Image is None:
            return path
        try:
            im = Image.open(path).convert("RGB")
        except Exception:
            return path
        gray = im.convert("L")
        w, h = gray.size
        limit = min(h, 260)
        px = gray.load()
        # a row is ink if any pixel is dark; the title band ends at the first run of
        # at least 8 ink-free rows (so descenders stay with the title)
        ink = [any(px[x, y] < 140 for x in range(0, w, 2)) for y in range(limit)]
        try:
            top = ink.index(True)
        except ValueError:
            return path
        y = top
        while y < limit:
            if not any(ink[y:y + 8]) and y + 8 <= limit:
                break
            y += 1
        end = y
        if end - top > 90 or end >= limit - 10:
            return path
        nxt = end
        while nxt < limit and not ink[nxt]:
            nxt += 1
        cut = max(0, (end + nxt) // 2)
        out = os.path.join(self.tmp, "crop_" + os.path.basename(path))
        im.crop((0, cut, w, h)).save(out)
        return out

    @staticmethod
    def _no_borders(t):
        tblPr = t._tbl.tblPr
        b = OxmlElement("w:tblBorders")
        for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
            e = OxmlElement("w:" + edge)
            e.set(qn("w:val"), "nil")
            b.append(e)
        look = tblPr.find(qn("w:tblLook"))
        if look is not None:
            look.addprevious(b)
        else:
            tblPr.append(b)

    def table(self, headers, rows, widths, size=8.5, align=None, caption=None, bold_first=False):
        """Grid table with a grey header row repeated on each page. Caption goes above."""
        if caption:
            n = self.next_tab()
            self.caption("Table %d." % n, caption, keep=True)
        t = self.doc.add_table(rows=1 + len(rows), cols=len(headers))
        t.style = self.doc.styles["Table Grid"]
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        tblPr = t._tbl.tblPr
        tw = tblPr.find(qn("w:tblW"))
        if tw is None:
            tw = OxmlElement("w:tblW")
            tblPr.append(tw)
        tw.set(qn("w:type"), "dxa")
        tw.set(qn("w:w"), str(int(sum(widths) / 2.54 * 1440)))
        mar = OxmlElement("w:tblCellMar")
        for side, v in (("left", 70), ("right", 70)):
            e = OxmlElement("w:" + side)
            e.set(qn("w:w"), str(v))
            e.set(qn("w:type"), "dxa")
            mar.append(e)
        look = tblPr.find(qn("w:tblLook"))
        if look is not None:
            look.addprevious(mar)
        else:
            tblPr.append(mar)
        grid = t._tbl.tblGrid
        for gc, w in zip(grid.findall(qn("w:gridCol")), widths):
            gc.set(qn("w:w"), str(int(w / 2.54 * 1440)))
        align = align or ["l"] * len(headers)
        for ri, vals in enumerate([headers] + rows):
            row = t.rows[ri]
            trPr = row._tr.get_or_add_trPr()
            cs = OxmlElement("w:cantSplit")
            trPr.append(cs)
            if ri == 0:
                th = OxmlElement("w:tblHeader")
                trPr.append(th)
            for ci, v in enumerate(vals):
                c = row.cells[ci]
                c.width = Cm(widths[ci])
                if ri == 0:
                    tcPr = c._tc.get_or_add_tcPr()
                    shd = OxmlElement("w:shd")
                    shd.set(qn("w:val"), "clear")
                    shd.set(qn("w:color"), "auto")
                    shd.set(qn("w:fill"), GREY)
                    tcPr.append(shd)
                c.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
                p = c.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.space_before = Pt(0)
                self.rich(p, str(v), size=size)
                if ri == 0 or (bold_first and ci == 0):
                    for r in p.runs:
                        r.bold = True
                a = align[ci]
                if ri > 0 and a == "r":
                    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
                elif a == "c" or ri == 0 and a != "l":
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        if len(rows) <= 12:  # small tables stay on one page with their caption
            for row in t.rows[:-1]:
                for c in row.cells:
                    for p in c.paragraphs:
                        p.paragraph_format.keep_with_next = True
        spacer = self.doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(2)
        spacer.paragraph_format.line_spacing = 0.8
        return t


# --------------------------------------------------------------------------
# report sections

class Report(object):
    def __init__(self, args):
        self.args = args
        self.D = Data(args)
        self.W = Doc()
        self.figs = os.path.join(args.results, "figures")
        self.demo = parse_demo(args.demo_log)
        self.pauses = pause_gaps(pause_run_dirs(self.D))
        self.e1_scan = e1_pause_scan(self.D)
        self.seed_rate = seed_rates(self.D)
        self.prefix = prefix_run(args.prefix_run) if args.prefix_run else None
        self.prefix_pauses = pause_gaps([args.prefix_run]) if self.prefix else None
        self.tests = count_tests(args)
        self.shots = screenshot_captions(os.path.join(REPO, "docs", "screenshots", "README.md"))
        self.fig_ids = {}
        self.k = self._key_numbers()

    # -- key numbers used in several sections -------------------------------

    def _key_numbers(self):
        D = self.D
        k = {}
        e1 = [c for c in D.conds("E1")]
        k["e1_n"] = {c: D.n_of("E1", c) for c in e1}
        for mode in ("cs", "p2p"):
            pts = [(D.n_of("E1", c), D.get("E1", c, mode, "dist_time_s")) for c in e1]
            k["e1_" + mode] = [(n, m, s) for n, (m, s) in pts if m is not None]
        cs = dict((n, m) for n, m, _ in k["e1_cs"])
        p2p = dict((n, m) for n, m, _ in k["e1_p2p"])
        both = sorted(set(cs) & set(p2p))
        k["nmax_both"] = both[-1] if both else None
        if both:
            n = both[-1]
            k["speedup"] = cs[n] / p2p[n]
            k["bound_speedup"] = D.bound(n, "cs") / D.bound(n, "p2p")
        k["ratios"] = {}
        for mode in ("cs", "p2p"):
            for n, m, _ in k["e1_" + mode]:
                k["ratios"][(mode, n)] = m / D.bound(n, mode)
        return k

    # -- 0. title -----------------------------------------------------------

    def title(self):
        W, D = self.W, self.D
        W.header_footer("CS3001 Computer Networks, Fall 2026  ·  Project 1 technical report  ·  "
                        "P2P file distribution with tracker and chunk swarming")
        W.doc.add_paragraph("Technical Report: BitTorrent-Style P2P File Distribution with "
                            "Tracker and Chunk Swarming", style="Title")
        W.para("Project 1, CS3001 Computer Networks, Fall 2026. National University of Computer "
               "and Emerging Sciences, Karachi, FAST School of Computing. Instructor: "
               "Dr Ghufran Ahmed.", after=4)
        W.table(["Member", "Roll No.", "Section"],
                [[n, r, SECTION] for n, r in TEAM], [6.0, 3.0, 3.0], size=10)
        # Section 7 states how many runs were included; the title page only warns
        # when the build does not hold the full matrix.
        complete = D.is_complete()
        if not complete:
            missing = sum(1 for kk in D.expected_cells
                          if D.cells.get(kk, {}).get("included", 0) < self.args.runs_per_cell)
            W.para("**DEVELOPMENT BUILD: %d of %d cells have fewer than %d included runs. "
                   "Not the final results; rebuild from the full matrix before submission.**"
                   % (missing, len(D.expected_cells), self.args.runs_per_cell),
                   size=8.5, color=RGBColor(0xC0, 0x00, 0x00), after=4)

    def abstract(self):
        W, D, k = self.W, self.D, self.k
        W.h1("Abstract")
        s = ["We built a BitTorrent-style swarm in Python (HTTP tracker, custom binary wire "
             "protocol over TCP, per-piece SHA-256, rarest-first, parallel download) and a "
             "client-server (CS) baseline, and measured both on a two-router, three-subnet "
             "Mininet topology with tc upload caps and netem impairments in %d runs."
             % D.n_included]
        n = k.get("nmax_both")
        if n:
            cs = D.mean("E1", "N%d" % n, "cs", "dist_time_s")
            pp = D.mean("E1", "N%d" % n, "p2p", "dist_time_s")
            s.append("With N = %d leechers the swarm distributed the %s MiB file in %s s against "
                     "%s s for CS, %.1f times faster (the textbook lower bounds predict %.1f "
                     "times); the measured times were %.2f and %.2f times their bounds."
                     % (n, f(D.file_size / 2 ** 20, 0), f(pp), f(cs), k["speedup"],
                        k["bound_speedup"], k["ratios"][("p2p", n)], k["ratios"][("cs", n)]))
        shares = [(D.n_of("E1", c), D.mean("E1", c, "p2p", "seed_share_pct"))
                  for c in D.conds("E1")]
        shares = [(nn, v) for nn, v in shares if v is not None]
        if len(shares) >= 2:
            s.append("The seed's share of the bytes leechers received fell from %s %% at N = %d to "
                     "%s %% at N = %d." % (f(shares[0][1]), shares[0][0], f(shares[-1][1]),
                                           shares[-1][0]))
        for exp, c0, c1, what in (("E2", "loss0", "loss5", "Adding 5 %% transit loss changed "
                                   "the N = 8 distribution time by %s."),
                                  ("E3", "rtt20", "rtt200", "Raising the transit RTT from 20 to "
                                   "200 ms changed the N = 8 time by %s.")):
            parts = []
            for mode in ("p2p", "cs"):
                ch = pct_change(D.mean(exp, c0, mode, "dist_time_s"),
                                D.mean(exp, c1, mode, "dist_time_s"))
                if ch is not None:
                    parts.append("%s %% for %s" % (signed(ch), MODE_LABEL[mode]))
            if parts:
                s.append(what % human_list(parts))
        tot = sum(v["included"] for v in D.cells.values())
        ok = sum(v["files_ok"] for v in D.cells.values())
        hf = sum(v["hash_failures"] for v in D.cells.values())
        if tot:
            s.append("In %d of %d included runs every output file matched the whole-file "
                     "SHA-256, with %d piece hash failures in total." % (ok, tot, int(hf)))
        if self.demo and self.demo.get("integrity"):
            h, b, c = self.demo["integrity"]
            s.append("In the live demo, a peer that corrupted 30 %% of its uploads triggered %s "
                     "hash failures and %s bans, and %s output files ended up corrupt."
                     % (h, b, c))
        W.body(" ".join(s))

    # -- 1. introduction ----------------------------------------------------

    def introduction(self):
        W, D = self.W, self.D
        W.h1("1. Introduction and Objectives")
        W.body("In client-server distribution the server's upload link is the bottleneck: "
               "sending an F-bit file to N clients takes at least N·F/u_{s}, so the time grows "
               "linearly with N. In a peer-to-peer (P2P) swarm every peer that holds a piece "
               "also uploads it, so the total upload capacity grows with the swarm. Kurose and "
               "Ross %s give the minimum distribution times" % cite("kr"))
        W.equation("D_{cs} = max{ N·F / u_{s} ,  F / d_{min} }")
        W.equation("D_{P2P} = max{ F / u_{s} ,  F / d_{min} ,  N·F / (u_{s} + N·u_{i}) }")
        Ns = [D.n_of("E1", c) for c in D.conds("E1")]
        W.body("We use F = %s bits (the %s-byte test file), seed upload u_{s} = %s Mbit/s, "
               "leecher upload u_{i} = %s Mbit/s and d_{min} = %s Mbit/s, the caps set with tc "
               "in the topology. For N = %s this gives D_{cs} = %s s and D_{P2P} = %s s, a "
               "ratio D_{cs}/D_{P2P} of %s. The proposal rounded F to 400 Mbit and quoted 64 s "
               "and 320 s at N = 16; with the exact file size the bounds are a little higher."
               % ("{:,}".format(int(D.F)), "{:,}".format(int(D.file_size)), f(D.u_s, 0),
                  f(D.u_i, 0), f(D.d_min, 0), human_list([str(n) for n in Ns]),
                  human_list([f(D.bound(n, "cs")) for n in Ns]),
                  human_list([f(D.bound(n, "p2p")) for n in Ns]),
                  human_list([f(D.bound(n, "cs") / D.bound(n, "p2p"), 2) for n in Ns])))
        W.body("The proposal's objectives were a tracker with peer expiry, discovery across all "
               "three subnets, rarest-first selection with a random first piece, per-piece "
               "verification with banning of bad senders, parallel pipelined downloading, and "
               "a quantitative comparison of P2P against CS and the bounds under scaling, loss "
               "and delay. Sections 2 to 5 cover what we built, Section 6 the method, Sections "
               "7 and 8 the results and why they look as they do, and Section 9 the live demo.")

    # -- 2. architecture ----------------------------------------------------

    def architecture(self):
        W = self.W
        W.h1("2. System Architecture and Addressing Plan")
        arch = os.path.join(REPO, "docs", "architecture.png")
        W.body("The system runs in Mininet %s on one machine (Figure %d). Two LinuxRouter nodes "
               "(r1, r2, `net.ipv4.ip_forward=1`) join three host LANs; each LAN is an Open "
               "vSwitch bridge (s1, s2, s3) in standalone mode with no controller. The tracker "
               "and the seed, which is also the HTTP server in CS mode, sit in LAN A; up to 16 "
               "leechers are spread over LANs A, B and C. Peer traffic is therefore a mix of "
               "switched (same LAN), one-hop (A to B through r1) and two-hop (A or B to C "
               "through r1 and r2) paths, and every flow to or from LAN C crosses the impaired "
               "transit link." % (cite("mininet"), W.fig_n + 1))
        if os.path.isfile(arch):
            self.fig_ids["arch"] = W.figure(
                arch, 15.0, "Architecture and addressing plan: subnets, routers, switches, "
                "link capacities, static routes, the flows of each protocol and the leecher "
                "activation order (drawn by docs/make_diagrams.py from the constants in "
                "common/ and topo/).")
        lan_hosts = defaultdict(list)
        for name, (ip, lan) in addressing.LEECHERS.items():
            lan_hosts[lan].append((int(name[1:]), name, ip))
        try:
            from topo import netconf  # type: ignore
            r_if = {"A": netconf.R1_LAN_A, "B": netconf.R1_LAN_B, "C": netconf.R2_LAN_C}
            tr = (netconf.R1_TRANSIT, netconf.R2_TRANSIT)
        except Exception:
            r_if = {"A": "r1-eth0", "B": "r1-eth1", "C": "r2-eth0"}
            tr = ("r1-eth2", "r2-eth1")
        rows = []
        for lan in sorted(addressing.LANS):
            hs = sorted(lan_hosts[lan])
            nodes = "%s to %s: %s to .%s" % (hs[0][1], hs[-1][1], hs[0][2], hs[-1][2].split(".")[-1])
            if lan == "A":
                nodes = ("tracker %s (TCP %d), seed %s (TCP %d peer, %d HTTP); " % (
                    addressing.TRACKER[1], addressing.TRACKER_PORT, addressing.SEED[1],
                    addressing.PEER_PORT, addressing.CS_PORT)) + nodes
            rows.append(["LAN %s" % lan, addressing.LANS[lan],
                         "%s (%s)" % (addressing.GATEWAYS[lan], r_if[lan]), nodes])
        rows.append(["Transit", "10.0.12.0/30", "point-to-point",
                     "%s 10.0.12.1, %s 10.0.12.2" % tr])
        W.table(["Subnet", "CIDR", "Gateway", "Nodes and addresses"], rows,
                [1.8, 2.6, 3.3, 9.3], size=8.5,
                caption="Addressing plan (from common/addressing.py). Every leecher listens on "
                        "TCP %d and uses ephemeral source ports for the connections it opens."
                        % addressing.PEER_PORT)
        ev = os.path.join(REPO, "results", "evidence")
        r1 = read_text(os.path.join(ev, "r1_ip_route.txt"))
        r2 = read_text(os.path.join(ev, "r2_ip_route.txt"))
        trc = read_text(os.path.join(ev, "traceroute_p16_to_tracker.txt"))
        txt = ("**Routing.** Static routes only: r1 reaches 10.0.3.0/24 via 10.0.12.2, and r2 "
               "reaches 10.0.1.0/24 and 10.0.2.0/24 via 10.0.12.1; every host's default route "
               "is its LAN gateway, and the topology builder checks all of this after start-up.")
        if trc:
            hops = re.findall(r"^\s*\d+\s+(\d+\.\d+\.\d+\.\d+)", trc, re.M)
            txt += (" The saved evidence (results/evidence/) holds both routing tables; below are "
                    "their static entries and a traceroute from p16 (LAN C) to the tracker, "
                    "whose hops %s cross both routers." % human_list(hops))
        W.body(txt)
        if trc:
            lines = []
            for t in (r1, r2):
                if t:
                    tl = t.strip().splitlines()
                    lines += [tl[0].rstrip()] + ["  " + ln.strip() for ln in tl[1:] if " via " in ln]
            lines += [ln.rstrip() for ln in trc.strip().splitlines()]
            W.code(lines, size=7.5)
        W.body("**Link caps and impairments.** Host-to-switch links are Mininet `TCLink`s with "
               "`use_tbf=True` %s: leechers upload at %s Mbit/s and download at %s Mbit/s, the "
               "seed uploads at %s Mbit/s, the tracker has %s Mbit/s both ways. Router links "
               "and the transit are plain links; topo/impair.py installs `netem rate %dmbit "
               "delay <d>ms loss <p>%% limit 10000` %s on both transit interfaces in every run, "
               "including the unimpaired one, so the transit always has a known capacity per "
               "direction. The 10 000-packet limit holds well over one bandwidth-delay product "
               "at 100 ms one-way delay (1.25 MB), so netem adds no tail drops of its own." % (
                   cite("tbf"), f(self.D.u_i, 0), f(self.D.d_min, 0), f(self.D.u_s, 0),
                   addressing.UPLOAD_MBPS["tracker"], addressing.TRANSIT_MBPS, cite("netem")))

    # -- 3. protocol design -------------------------------------------------

    def protocol(self):
        W = self.W
        W.h1("3. Protocol Design")
        W.h2("3.1 Tracker HTTP API")
        W.body("The tracker is a threaded Flask application on TCP %d %s. `GET /announce` takes "
               "`info_hash`, `peer_id` (hex), `port`, `uploaded`, `downloaded`, `left` and "
               "`event` (`started`, `completed`, `stopped` or empty for a periodic announce) "
               "and returns JSON `{interval: 10, peers: [...], complete, incomplete}` with up "
               "to 30 random other peers. The peer's IP is always the socket's remote address, "
               "and a peer_id stays bound to the IP that registered it (HTTP 403 otherwise). "
               "`stopped` removes a peer; a reaper thread removes peers silent for 30 s every "
               "5 s. `GET /scrape` returns the swarm counts and `GET /debug/state` the whole "
               "table; malformed parameters get HTTP 400." % (addressing.TRACKER_PORT,
                                                              cite("py")))
        W.h2("3.2 Peer wire protocol")
        npieces = int(math.ceil(self.D.file_size / 262144.0))
        bf = int(math.ceil(npieces / 8.0))
        W.body("Peers speak a length-prefixed binary protocol, tagged `%s`, over TCP %d: a "
               "4-byte big-endian `length` (type byte plus payload), a 1-byte `type`, then the "
               "payload; `length` 0 is a KEEPALIVE. A frame longer than %d bytes closes the "
               "connection, which bounds what a remote can make us allocate. Table %d lists the "
               "messages; the design follows BitTorrent %s with whole-piece requests and "
               "SHA-256 instead of SHA-1. HANDSHAKE is the first message in both directions and "
               "BITFIELD the second; a wrong tag, a different info_hash, our own peer_id or a "
               "banned peer closes the connection. The JSON manifest holds the size, the piece "
               "size (256 KiB, %d pieces), one SHA-256 per piece and the whole-file SHA-256; "
               "`info_hash` is the SHA-256 of the canonical manifest JSON without it "
               "(`sort_keys`, compact separators), sent as 32 raw bytes. peer_ids are derived "
               "from the run's RNG seed and the peer name, so runs are repeatable. Figure %d "
               "shows one leecher's life cycle." % (
                   protocol.PROTOCOL_TAG.decode(), addressing.PEER_PORT, protocol.MAX_FRAME_LEN,
                   W.tab_n + 1, cite("bep3", "cohen"), npieces, W.fig_n + 1))
        rows = [
            ["0", "HANDSHAKE", "tag `%s` (6 B) + info_hash (%d B) + peer_id (%d B)" % (
                protocol.PROTOCOL_TAG.decode(), protocol.INFO_HASH_LEN, protocol.PEER_ID_LEN),
             str(1 + protocol.HANDSHAKE_PAYLOAD_LEN)],
            ["1", "BITFIELD", "ceil(pieces/8) bytes, piece 0 = MSB of byte 0, spare bits 0",
             str(1 + bf)],
            ["2", "REQUEST", "uint32 piece index (whole piece, no sub-blocks)", "5"],
            ["3", "PIECE", "uint32 piece index + piece bytes", str(1 + 4 + 262144)],
            ["4", "HAVE", "uint32 piece index, sent to every connected peer", "5"],
            ["–", "KEEPALIVE", "none (length 0, no type byte)", "0"],
        ]
        W.table(["Type", "Name", "Payload", "length"], rows, [1.2, 2.6, 10.6, 2.0], size=8.5,
                align=["c", "l", "l", "r"],
                caption="Peer wire messages (common/protocol.py); length is the value of the "
                        "length field for the %d-piece test file." % npieces)
        mf = os.path.join(REPO, "docs", "message_flow.png")
        if os.path.isfile(mf):
            self.fig_ids["flow"] = W.figure(
                mf, 14.0, "Message flow of one leecher: announce over HTTP, TCP and P2PCN1 "
                "handshake, BITFIELD exchange, pipelined REQUEST/PIECE with HAVE broadcast, "
                "uploads to other peers, periodic re-announce, completion and exit.")
        W.h2("3.3 Piece selection, connections and verification")
        W.bullets([
            "**Piece selection** (peer/picker.py). The first piece is random among those the "
            "remote holds, so a newcomer soon has something to trade; after that, rarest-first "
            "among pieces not held, not in flight and held by that remote (availability counts "
            "each connected peer once, ties broken by the seeded RNG). **Endgame:** when every "
            "missing piece is in flight, a duplicate may go to a different peer, at most 2 "
            "copies, only on an otherwise idle connection; with no CANCEL the first copy wins.",
            "**Two-way connections.** Each side of a TCP connection requests what the other has "
            "and serves its REQUESTs, whichever side dialled. A peer dials up to 4 peers and "
            "accepts up to 20, one connection per pair; complete peers, the seed included, dial "
            "out to peers still downloading, and a connection closes once both ends are "
            "complete. Separate reader and upload tasks keep a tc-paced upload from stalling "
            "downloads.",
            "**Adaptive request depth.** A connection keeps about 3 s of its measured delivery "
            "rate outstanding, 1 to 5 requests, so a source shared by many downloaders holds "
            "few of our requests while another holder could serve them now.",
            "**Verification and banning.** Every PIECE is hashed before `pwrite` to its offset "
            "in a preallocated file; then HAVE goes to every connected peer. A bad hash "
            "re-queues the piece elsewhere (the sender is excluded for it) and adds a strike; 3 "
            "strikes ban the sender. The whole file is hashed on completion.",
            "**Timeouts and churn.** A connection that delivers nothing for 15 s while requests "
            "are outstanding is closed and its pieces return to the pool; a slow but steady "
            "uploader is not cut off. Errors close only the affected connection. Peers "
            "re-announce every 10 s and refill free slots; a connection useless both ways for "
            "5 s is replaced. A seed run with `--leave-after-upload-bytes` leaves only once "
            "other peers have also advertised every piece, since bytes uploaded alone do not "
            "prove a full copy exists elsewhere.",
        ])
        W.h2("3.4 Client-server baseline")
        W.body("In CS mode the seed host runs only `cs_server`, a `ThreadingHTTPServer` on TCP "
               "%d; each leecher runs `cs_client`, which streams the file in 64 KiB reads, "
               "verifies piece and whole-file hashes as bytes arrive and logs in the peers' "
               "schema. The tracker is not used, so both modes share hosts, caps, file and "
               "measurement ruler and differ only in who uploads." % addressing.CS_PORT)

    # -- 4. implementation and testing -------------------------------------

    def implementation(self):
        W = self.W
        W.h1("4. Implementation and Testing")
        mods = module_lines()
        total = sum(nl for _, _, nl, _ in mods)
        n, how = self.tests
        swarm = re.findall(r"^def (test_\w+)", read_text(os.path.join(REPO, "tests",
                                                                       "test_local_swarm.py")) or "",
                           re.M)
        swarm_txt = human_list([SWARM_TEST_TEXT.get(s, s[5:].replace("_", " ")) for s in swarm])
        count_txt = ("%d tests" % n if how == "collected"
                     else "%d test functions (parametrised cases counted once)" % n)
        W.body("The code base has {:,} non-blank lines: {}. Each peer is a single asyncio {} "
               "process, and the protocol is implemented from scratch rather than on top of a "
               "BitTorrent library. The code targets Python 3.8, the version the Mininet 2.3 VM "
               "ships, and the test suite was run on both 3.8 and 3.12. Every component logs "
               "JSON lines stamped with `time.time()`; because all Mininet hosts share one "
               "kernel clock, timestamps from different hosts can be compared directly.".format(
                   total, ", ".join("{} {:,}".format(g, nl) for g, _, nl, _ in mods), cite("py")))
        W.body("`make test` runs %s, none of which need Mininet or root. They cover the codec's "
               "frame limits, manifest creation, the picker, the tracker (through Flask's test "
               "client, including expiry and the 400 and 403 cases), storage, the CS baseline, "
               "the analysis and plotting code, and the Wireshark dissector (through tshark). "
               "%s end-to-end tests start a real tracker, seeds and leechers as subprocesses on "
               "127.0.0.1: %s." % (count_txt, NUM_WORD.get(len(swarm), str(len(swarm))).capitalize(),
                                   swarm_txt))

    # -- 5. packet capture evidence -----------------------------------------

    def captures(self):
        W = self.W
        W.h1("5. Packet Capture Evidence")
        ann = read_text(os.path.join(REPO, "pcaps", "announce.txt")) or ""
        m = re.search(r"# check: (\d+) GET /announce requests, (\d+) HTTP 200", ann)
        intro = ("`make evidence` runs an N = 8 swarm on the 5 %% loss condition and records "
                 "three captures with tcpdump %s: the tracker port on the tracker host, port %d "
                 "on leecher p1, and the transit interface r1-eth2 with a 96-byte snaplen "
                 "(pcaps/announce, peerwire and transit_loss5.pcapng). We render the annotated "
                 "figures from tshark output with our Lua dissector (evidence/p2pcn.lua), which "
                 "reassembles messages across TCP segments, so every frame number and value in "
                 "them comes from the pcaps." % (cite("ws"), addressing.PEER_PORT))
        if m:
            intro += (" The announce capture holds %s `GET /announce` requests and %s HTTP 200 "
                      "replies carrying JSON peer lists" % (m.group(1), m.group(2)))
            intro += ("; docs/screenshots/01 to 03 show an announce request and reply and the "
                      "HANDSHAKE/BITFIELD exchange (length %d HANDSHAKE and length %d BITFIELD, "
                      "the same info_hash both ways)." % (
                          1 + protocol.HANDSHAKE_PAYLOAD_LEN,
                          1 + int(math.ceil(math.ceil(self.D.file_size / 262144.0) / 8.0)))
                      if self.shots else ".")
        W.body(intro)
        sel = [
            ("04_request_piece_have.png", 12.0,
             "REQUEST, a 256 KiB PIECE reassembled from many TCP segments, and the HAVE "
             "broadcast it triggers."),
            ("05_transit_retransmissions.png", 11.0,
             "Loss recovery on the transit link at 5 % netem loss."),
        ]
        present = [nm for nm, _, _ in sel
                   if os.path.isfile(os.path.join(REPO, "docs", "screenshots", nm))]
        tl = read_text(os.path.join(REPO, "pcaps", "transit_loss5.txt")) or ""
        m = re.search(r"TCP packets (\d+), retransmissions (\d+) \(([\d.]+)% of packets\); TCP "
                      r"payload bytes (\d+), retransmitted (\d+) \(([\d.]+)%\)", tl)
        if m:
            W.body("In the transit capture tshark flags %s of %s TCP packets as retransmissions, "
                   "%s %% of the payload bytes. The tap sits after netem, so dropped originals "
                   "never appear: each drop shows as a \"previous segment not captured\" gap, "
                   "then duplicate ACKs with SACK blocks and a fast retransmission, or a timeout "
                   "retransmission when too few duplicate ACKs return%s." % (
                       "{:,}".format(int(m.group(2))), "{:,}".format(int(m.group(1))),
                       m.group(6), (" (Figure %d)" % (W.fig_n + 1 + present.index(
                           "05_transit_retransmissions.png")))
                       if "05_transit_retransmissions.png" in present else ""))
        for name, width, title in sel:
            p = os.path.join(REPO, "docs", "screenshots", name)
            if not os.path.isfile(p):
                continue
            meta = self.shots.get(name)
            text = title
            if meta:
                text += " Capture `%s`, filter `%s`. Marked: %s." % (
                    meta[0], meta[1], meta[2].rstrip("."))
            self.fig_ids[name] = W.figure(p, width, text, crop_title=True)

    # -- 6. methodology -----------------------------------------------------

    def methodology(self):
        W, D = self.W, self.D
        W.h1("6. Experimental Methodology")
        kern = D.common_meta("kernel")
        pyv = D.common_meta("python_version")
        cpus = D.common_meta("cpu_count")
        plat = "All runs used Mininet 2.3 with Open vSwitch on Ubuntu 24.04 under WSL2"
        if kern:
            plat += " (kernel %s" % kern
            plat += ", Python %s" % pyv if pyv else ""
            plat += ", %s logical CPUs)" % cpus if cpus else ")"
        W.body(plat + ". Table %d lists the conditions. Each cell (condition × mode) is run %d "
               "times, interleaved across modes (run 1 CS, run 1 P2P, run 2 CS, ...) so drift "
               "in machine load hits both modes alike. Each run's RNG seed comes from "
               "(experiment, condition, mode, run), so any single run can be repeated exactly." %
               (W.tab_n + 1, self.args.runs_per_cell))
        rows = []
        for exp in cond_mod.EXPERIMENTS:
            cs = cond_mod.get_conditions(exp)
            rows.append([EXP_TITLE[exp], ", ".join(c["cond_id"] for c in cs),
                         {"E1": "N = " + ", ".join(str(c["n"]) for c in cs),
                          "E2": "loss " + ", ".join("%g %%" % c["loss_pct"] for c in cs)
                          + " (both directions)",
                          "E3": "one-way delay " + ", ".join("%d" % c["delay_ms"] for c in cs)
                          + " ms (RTT " + ", ".join("%d" % (2 * c["delay_ms"]) for c in cs)
                          + " ms)"}[exp],
                         {"E1": "no delay, no loss", "E2": "N = %d, RTT %d ms" % (
                             cs[0]["n"], 2 * cs[0]["delay_ms"]),
                          "E3": "N = %d, 0 %% loss" % cs[0]["n"]}[exp],
                         "%d × 2 × %d = %d" % (len(cs), self.args.runs_per_cell,
                                               len(cs) * 2 * self.args.runs_per_cell)])
        W.table(["Experiment", "Ids", "Varied (transit link)", "Held constant", "Runs"], rows,
                [2.6, 3.2, 5.6, 3.1, 2.5], size=8.5,
                caption="Conditions (experiments/conditions.py), each run in CS and P2P mode; "
                        "transit netem rate %d Mbit/s throughout." % addressing.TRANSIT_MBPS)
        spreads = [v for v in D.meta_values("launch_spread_s") if isinstance(v, (int, float))]
        loads = [v[0] for v in D.meta_values("load_avg_start") if isinstance(v, list) and v]
        drops = [((m.get("tcpdump") or {}).get("dropped_by_kernel") or 0) for m in D.metas.values()]
        facts = []
        if spreads:
            facts.append("all N leechers started within %s s of each other" % f(max(spreads), 3))
        if loads:
            facts.append("the 1-minute load average at run start was %s to %s" % (
                f(min(loads), 2), f(max(loads), 2)))
        if drops:
            facts.append("tcpdump dropped %d packets in total" % sum(drops))
        W.body("**Harness** (experiments/run_experiment.py, as root). Per run: clean Mininet "
               "state and build a fresh network; install the transit netem qdisc (saving `tc -s "
               "qdisc` before and after); read the r1-eth2 byte counters; start `tcpdump -s 96` "
               "on r1-eth2; start the tracker and seed (P2P) or `cs_server` (CS); launch all N "
               "leechers back to back; wait until every leecher logs `complete` or 900 s pass; "
               "then read the counters, stop everything, check each output's SHA-256 and store "
               "logs, pcap and a `meta.json`. P2P leechers keep seeding after finishing, as the "
               "fluid model assumes; incomplete runs are kept and marked, never dropped.%s" % (
                   (" Recorded metadata over %d runs: " % len(D.metas) + "; ".join(facts) + ".")
                   if facts else ""))
        W.body("**Metrics** (experiments/analyze.py). //Distribution time//: last leecher's "
               "`complete` minus first leecher's `start`, defined only if all completed. "
               "//Throughput//: file bits over each leecher's own elapsed time (mean, minimum, "
               "per-LAN mean). //Seed share//: fraction of bytes received from the seed's IP "
               "(100 %% in CS). //Transit utilisation//: r1-eth2 tx+rx bytes over the "
               "distribution time relative to %d Mbit/s. "
               "//Tracker latency//: announce request-to-reply time at the peer (mean, p95). "
               "//Retransmission %%//: tcp.len of packets tshark flags as retransmissions over "
               "tcp.len of all TCP packets in the transit capture; tcp.len comes from the IP "
               "header, so the 96-byte snaplen does not affect it. The bounds ignore RTT, loss, "
               "slow start and header overhead, so we read them as floors." %
               addressing.TRANSIT_MBPS)

    # -- 7. results ---------------------------------------------------------

    def results(self):
        W, D, k = self.W, self.D, self.k
        W.h1("7. Results")
        counts = D.runs_per_cell_counts()
        failed = D.failed_runs()
        cnt_txt = ", ".join("%d cell%s with %d" % (v, "" if v == 1 else "s", n)
                            for n, v in sorted(counts.items(), reverse=True))
        missing_cells = [kk for kk in D.expected_cells if kk not in D.cells]
        txt = ("Of the %d run directories in results.csv, %d are included (status ok, every "
               "leecher completed); runs per cell: %s." % (
                   D.n_runs, D.n_included, cnt_txt or "none"))
        if failed:
            txt += " Excluded runs: %s." % "; ".join(failed)
        else:
            txt += " No run failed or timed out."
        if missing_cells:
            txt += (" %d of the %d cells have no runs in this results directory, so their rows "
                    "and figures are absent." % (len(missing_cells), len(D.expected_cells)))
        nf = len(self._planned_result_figs())
        ftxt = ""
        if nf == 1:
            ftxt = "; Figure %d plots the main metrics" % (W.fig_n + 1)
        elif nf > 1:
            ftxt = "; Figures %d to %d plot the main metrics" % (W.fig_n + 1, W.fig_n + nf)
        W.body(txt + " Tables %d and %d give every cell%s." % (W.tab_n + 1, W.tab_n + 2, ftxt))
        self._tables()
        self._e1()
        self._e2()
        self._e3()
        self._common_metrics()
        self._expected_vs_measured()

    def _has_exp(self, exp):
        return any(self.D.mean(exp, c, m, "dist_time_s") is not None
                   for c in self.D.conds(exp) for m in cond_mod.MODES)

    def _png(self, name):
        p = os.path.join(self.figs, name + ".png")
        return p if os.path.isfile(p) else None

    def _planned_result_figs(self):
        """Figure blocks Section 7 will place, with the same tests the sections use."""
        out = []
        if self._has_exp("E1") and (self._png("e1_dist_time") or self._png("e1_seed_share")):
            out.append("e1")
        if self._has_exp("E2"):
            out += [n for n in ("e2_dist_time_retrans", "e2_subnet_tput") if self._png(n)]
        if self._has_exp("E3") and self._png("e3_dist_time_vs_rtt"):
            out.append("e3")
        return out

    def _cells_in_order(self):
        out = []
        for exp in cond_mod.EXPERIMENTS:
            for c in D_conds(self.D, exp):
                for m in cond_mod.MODES:
                    if (exp, c, m) in self.D.cells or (exp, c, m) in self.D.summary:
                        out.append((exp, c, m))
        return out

    def _label(self, exp, c):
        cd = self.D.cond_by_id[(exp, c)]
        if exp == "E1":
            return "E1 N=%d" % cd["n"]
        if exp == "E2":
            return "E2 %g %% loss" % cd["loss_pct"]
        return "E3 %d ms RTT" % (2 * cd["delay_ms"])

    def _tables(self):
        W, D = self.W, self.D
        rows_a, rows_b = [], []
        for exp, c, m in self._cells_in_order():
            cell = D.cells.get((exp, c, m), {"included": 0, "total": 0, "files_ok": 0,
                                              "hash_failures": 0})
            n = D.n_of(exp, c)
            dt, ds = D.get(exp, c, m, "dist_time_s")
            b = D.bound(n, m)
            lab = self._label(exp, c)
            g = lambda metric, nd=1: pm(*D.get(exp, c, m, metric), nd=nd)  # noqa: E731
            rows_a.append([lab, MODE_LABEL[m], "%d/%d" % (cell["included"], cell["total"]),
                           pm(dt, ds), f(b), f(dt / b, 2) if dt else "–",
                           g("mean_peer_tput_mbps", 2), g("min_peer_tput_mbps", 2),
                           g("seed_share_pct")])
            lat_m = D.get(exp, c, m, "tracker_latency_ms_mean")
            lat_p = D.get(exp, c, m, "tracker_latency_ms_p95")
            rows_b.append([lab, MODE_LABEL[m], g("transit_util_pct"),
                           pm(*lat_m) if lat_m[0] is not None else "–",
                           pm(*lat_p) if lat_p[0] is not None else "–",
                           g("retrans_pct", 2), "%d" % int(cell["hash_failures"]),
                           "%d/%d" % (cell["files_ok"], cell["included"])])
        W.table(["Cell", "Mode", "Runs", "Dist. time (s)", "Bound (s)", "Ratio",
                 "Mean tput (Mbps)", "Min tput (Mbps)", "Seed share (%)"], rows_a,
                [2.5, 1.0, 1.1, 2.4, 1.4, 1.1, 2.4, 2.4, 2.1], size=7.5,
                align=["l", "c", "c", "r", "r", "r", "r", "r", "r"],
                caption="Timing and throughput per cell: mean ± sample standard deviation over "
                        "included runs (a single value means one run). Runs = included/total. "
                        "Bound is D_{cs} for CS rows and D_{P2P} for P2P rows; Ratio = mean "
                        "distribution time / bound.")
        W.table(["Cell", "Mode", "Transit util. (%)", "Tracker lat. mean (ms)",
                 "Tracker lat. p95 (ms)", "Retrans. (%)", "Hash fails", "Files OK"], rows_b,
                [2.5, 1.0, 2.4, 2.8, 2.8, 2.3, 1.4, 1.4], size=7.5,
                align=["l", "c", "r", "r", "r", "r", "r", "r"],
                caption="Network metrics per cell (mean ± std). Tracker latency is absent for "
                        "CS, which does not use the tracker; hash failures are summed over the "
                        "included runs; Files OK counts runs in which every output verified.")

    # E1 ---------------------------------------------------------------------

    def _e1(self):
        W, D, k = self.W, self.D, self.k
        W.h2("7.1 E1: scaling with swarm size")
        a = os.path.join(self.figs, "e1_dist_time.png")
        b = os.path.join(self.figs, "e1_seed_share.png")
        have = [p for p in (a, b) if os.path.isfile(p)]
        cs, p2p = k["e1_cs"], k["e1_p2p"]
        if not cs and not p2p:
            W.body("No E1 runs are in this results directory.")
            return
        s = []
        if len(cs) >= 3:
            slope, icpt, r2 = linfit([n for n, _, _ in cs], [m for _, m, _ in cs])
            ideal = D.F / (D.u_s * 1e6)
            if r2 >= 0.98:
                shape = "grows linearly with N"
            elif slope > 0:
                shape = "grows with N but not cleanly linearly"
            else:
                shape = "does not grow with N"
            s.append("Client-server time %s: a least-squares line through the %d measured "
                     "points has slope %s s per leecher (R² = %s), against the bound's slope "
                     "F/u_{s} = %s s, a ratio of %s." % (shape, len(cs), f(slope), f(r2, 3),
                                                         f(ideal), f(slope / ideal, 2)))
        elif cs:
            s.append("Client-server was measured at N = %s, taking %s s." % (
                human_list([str(n) for n, _, _ in cs]),
                human_list([f(m) for _, m, _ in cs])))
        if len(p2p) >= 2:
            (n0, m0, _), (n1, m1, _) = p2p[0], p2p[-1]
            grow = m1 / m0
            bgrow = D.bound(n1, "p2p") / D.bound(n0, "p2p")
            if grow < 0.5 * (n1 / float(n0)):
                shape = "sublinearly"
            elif grow < n1 / float(n0):
                shape = "less than proportionally"
            else:
                shape = "at least linearly"
            s.append("P2P time grows %s: from N = %d to N = %d (%s times the leechers) it rose "
                     "%s times, from %s s to %s s, while D_{P2P} rises %s times." % (
                         shape, n0, n1, f(n1 / float(n0), 0), f(grow, 2), f(m0), f(m1),
                         f(bgrow, 2)))
            if len(p2p) >= 3:
                slopes = [(p2p[i + 1][1] - p2p[i][1]) / float(p2p[i + 1][0] - p2p[i][0])
                          for i in range(len(p2p) - 1)]
                if all(b_ < a_ for a_, b_ in zip(slopes, slopes[1:])):
                    s.append("Each extra leecher adds less time than the last (%s s per "
                             "leecher between successive N): the curve flattens because every "
                             "new peer brings its own upload capacity." %
                             human_list([f(x, 2) for x in slopes]))
                else:
                    s.append("The added time per extra leecher (%s s between successive N) "
                             "does not shrink monotonically over the measured range." %
                             human_list([f(x, 2) for x in slopes]))
        n = k.get("nmax_both")
        if n:
            s.append("At N = %d P2P was %s times faster than CS; the bounds allow %s times." % (
                n, f(k["speedup"], 2), f(k["bound_speedup"], 2)))
        rr = [(n_, k["ratios"][("p2p", n_)]) for n_, _, _ in p2p]
        rc = [(n_, k["ratios"][("cs", n_)]) for n_, _, _ in cs]
        if rr:
            s.append("Measured time over bound was %s for P2P and %s for CS across N "
                     "(Section 8 explains the gap)." % (
                         span_txt([r for _, r in rr]), span_txt([r for _, r in rc])))
        sh = [(D.n_of("E1", c), D.get("E1", c, "p2p", "seed_share_pct")) for c in D.conds("E1")]
        sh = [(nn, mm) for nn, (mm, _) in sh if mm is not None]
        if sh:
            cap = [(nn, D.u_s / (D.u_s + nn * D.u_i) * 100) for nn, _ in sh]
            dev = max(abs(mm - cc) for (_, mm), (_, cc) in zip(sh, cap))
            trend = "fell" if sh[-1][1] < sh[0][1] else "did not fall, going"
            sent = ("The seed's share of received bytes %s from %s %% to %s %% as N went from %d "
                    "to %d. If every uplink were equally busy, the seed would supply its share "
                    "of the swarm's upload capacity, u_{s}/(u_{s}+N·u_{i}): %s. " % (
                        trend, f(sh[0][1]), f(sh[-1][1]), sh[0][0], sh[-1][0],
                        human_list(["%s %% at N = %d" % (f(c_, 1), nn) for nn, c_ in cap])))
            if dev <= 5:
                sent += ("The measured share stays within %s percentage points of that, so "
                         "leechers contributed upload in proportion to their capacity." % f(dev))
            else:
                sent += ("The measured share differs from that by up to %s percentage points."
                         % f(dev))
            s.append(sent)
        W.body(" ".join(s))
        if len(have) == 2:
            self.fig_ids["e1"] = W.figure_pair(
                have, "E1. (a) Distribution time vs N, mean ± one standard deviation, with "
                      "D_{cs} and D_{P2P} as dashed lines. (b) Seed upload share in the P2P "
                      "swarm vs N.")
        elif have:
            self.fig_ids["e1"] = W.figure(have[0], 11, "E1 results (mean ± one standard "
                                                         "deviation).")

    # E2 ---------------------------------------------------------------------

    def _e2(self):
        W, D = self.W, self.D
        W.h2("7.2 E2: transit packet loss")
        cs_ = D_conds(D, "E2")
        pts = {m: [(D.cond_by_id[("E2", c)]["loss_pct"], D.get("E2", c, m, "dist_time_s"))
                   for c in cs_] for m in cond_mod.MODES}
        if not any(v[1][0] is not None for m in pts for v in pts[m]):
            W.body("No E2 runs are in this results directory.")
            return
        base = cs_[0]
        cd = D.cond_by_id[("E2", base)]
        rtt = 2 * cd["delay_ms"] / 1000.0
        s = []
        for m in ("p2p", "cs"):
            seq = [(l_, mm, sd) for l_, (mm, sd) in pts[m] if mm is not None]
            if len(seq) >= 2:
                s.append(self._change_sentence(MODE_LABEL[m], seq, "%g %% loss"))
        rt = {}
        for m in ("p2p", "cs"):
            vals = [(D.cond_by_id[("E2", c)]["loss_pct"], D.mean("E2", c, m, "retrans_pct"))
                    for c in cs_]
            vals = [(l_, v) for l_, v in vals if v is not None]
            if vals:
                rt[m] = vals
        if rt:
            losses = {m: [l_ for l_, _ in v] for m, v in rt.items()}
            if len(rt) == 2 and losses["p2p"] == losses["cs"]:
                s.append("Retransmissions made up %s %% of transit bytes at %s %% loss for P2P, "
                         "and %s %% for CS." % (
                             human_list([f(v, 2) for _, v in rt["p2p"]]),
                             human_list(["%g" % l_ for l_ in losses["p2p"]]),
                             human_list([f(v, 2) for _, v in rt["cs"]])))
            else:
                s.append("Retransmissions made up %s of transit bytes." % "; ".join(
                    "%s for %s" % (human_list(["%s %% at %g %% loss" % (f(v, 2), l_)
                                               for l_, v in vals]), MODE_LABEL[m])
                    for m, vals in rt.items()))
        hi = cs_[-1]
        loss_hi = D.cond_by_id[("E2", hi)]["loss_pct"] / 100.0
        s.append(self._lan_c_sentence("E2", base, hi, "0 %% to %g %% loss" % (loss_hi * 100)))
        m2 = mathis_mbps(rtt, 0.02)
        m5 = mathis_mbps(rtt, loss_hi)
        share = D.u_s / cd["n"]
        csc = pct_change(D.mean("E2", base, "cs", "dist_time_s"),
                         D.mean("E2", hi, "cs", "dist_time_s"))
        sent = ("The Mathis et al. %s estimate for one TCP flow at %d ms RTT is %s Mbps at 2 %% "
                "and %s Mbps at %g %% loss, while a CS client's fair share of the seed's %s "
                "Mbit/s is only %s Mbps and a P2P connection from a %s Mbit/s leecher carries "
                "less still." % (cite("mathis"), rtt * 1000, f(m2, 1), f(m5, 1),
                                 loss_hi * 100, f(D.u_s, 0), f(share, 2), f(D.u_i, 0)))
        if share < m5:
            if csc is not None and csc >= 10:
                sent += (" So the steady-state loss rate alone should not limit a CS flow; the "
                         "measured %s %% comes from recovery episodes (timeouts, and window "
                         "halvings the shallow tbf queues cannot absorb; see Section 8.3)."
                         % signed(csc))
            elif csc is not None:
                sent += (" So the steady-state loss rate alone should not limit a CS flow, "
                         "which fits the small measured change of %s %%." % signed(csc))
        else:
            sent += (" At this loss rate the loss-limited rate of a single flow can become the "
                     "bottleneck for CS clients.")
        s.append(sent)
        W.body(" ".join(s))
        for name, text in (("e2_dist_time_retrans", "E2. Distribution time (left) and transit "
                            "retransmission percentage (right) vs transit loss, N = 8, 20 ms RTT; "
                            "mean ± one standard deviation."),
                           ("e2_subnet_tput", "E2. Mean leecher throughput per subnet vs transit "
                            "loss, for CS (left) and P2P (right); LAN C is the only subnet "
                            "behind the transit link.")):
            p = os.path.join(self.figs, name + ".png")
            if os.path.isfile(p):
                self.fig_ids[name] = W.figure(p, 13.5, text)

    def _lan_c_sentence(self, exp, c0, c1, span, why=True):
        """How LAN C's throughput changed between two conditions, against LANs A and B."""
        D = self.D
        parts, hardest, not_hardest = [], [], []
        for m in ("p2p", "cs"):
            ch = {}
            for lan in ("a", "b", "c"):
                ch[lan] = pct_change(D.mean(exp, c0, m, "tput_lan_%s_mbps" % lan),
                                     D.mean(exp, c1, m, "tput_lan_%s_mbps" % lan))
            ab = [ch[x] for x in ("a", "b") if ch[x] is not None]
            if ch["c"] is None or not ab:
                continue
            dab = sum(ab) / len(ab)
            parts.append("%s %% in %s (LANs A and B: %s %%)" % (signed(ch["c"]), MODE_LABEL[m],
                                                                 signed(dab)))
            (hardest if ch["c"] < dab - 5 else not_hardest).append(MODE_LABEL[m])
        if not parts:
            return ""
        out = "Going from %s, mean leecher throughput in LAN C changed by %s." % (
            span, " and by ".join(parts))
        if hardest:
            out += (" LAN C%s took the largest hit in %s" % (
                ", where every flow crosses the impaired link," if why else "",
                "both modes" if len(hardest) == 2 else human_list(hardest)))
            out += (", but did not lose measurably more than the other subnets in %s." %
                    human_list(not_hardest) if not_hardest else ".")
        else:
            out += (" LAN C did not lose measurably more than the other subnets (that is, by "
                    "more than 5 percentage points).")
        return out

    def _change_sentence(self, label, seq, xfmt):
        """'<label> time rose from a ± s to b ± s (+x %) between ...', spread-aware."""
        (x0, m0, s0), (x1, m1, s1) = seq[0], seq[-1]
        ch = pct_change(m0, m1)
        spread = (s0 or 0.0) + (s1 or 0.0)
        mid = ""
        if len(seq) > 2:
            mid = " (%s)" % human_list(["%s s at %s" % (f(mm), xfmt % x)
                                        for x, mm, _ in seq[1:-1]])
        ends = "%s s at %s to %s s at %s%s" % (pm(m0, s0), xfmt % x0, pm(m1, s1), xfmt % x1, mid)
        if abs(m1 - m0) <= spread:
            return ("%s distribution time stayed within the run-to-run spread, going from %s "
                    "(%s %%)." % (label, ends, signed(ch)))
        return "%s distribution time %s by %s %%, from %s." % (
            label, "rose" if ch > 0 else "fell", f(abs(ch)), ends)

    # E3 ---------------------------------------------------------------------

    def _e3(self):
        W, D = self.W, self.D
        W.h2("7.3 E3: transit delay")
        cs_ = D_conds(D, "E3")
        s = []
        incs = {}
        for m in ("p2p", "cs"):
            seq = [(2 * D.cond_by_id[("E3", c)]["delay_ms"],) + D.get("E3", c, m, "dist_time_s")
                   for c in cs_]
            seq = [x for x in seq if x[1] is not None]
            if len(seq) >= 2:
                s.append(self._change_sentence(MODE_LABEL[m], seq, "%d ms RTT"))
                incs[m] = pct_change(seq[0][1], seq[-1][1])
        if not s:
            W.body("No E3 runs are in this results directory.")
            return
        hi = cs_[-1]
        rtt_hi = 2 * D.cond_by_id[("E3", hi)]["delay_ms"] / 1000.0
        bdp_i = D.u_i * 1e6 * rtt_hi / 8 / 1000
        bdp_s = D.u_s * 1e6 * rtt_hi / 8 / 1000
        s.append(self._lan_c_sentence("E3", cs_[0], hi, "%d to %d ms RTT" % (
            2 * D.cond_by_id[("E3", cs_[0])]["delay_ms"], rtt_hi * 1000), why=False))
        s.append("The bounds do not depend on RTT, but at %d ms the bandwidth-delay product is "
                 "%s kB for a %s Mbit/s leecher and %s kB for the %s Mbit/s seed, far more than "
                 "the roughly 15 to 30 kB of queue and burst that Mininet's tbf leaves on each "
                 "shaped port (Section 8.3)." % (
                     rtt_hi * 1000, f(bdp_i, 0), f(D.u_i, 0), f(bdp_s, 0), f(D.u_s, 0)))
        W.body(" ".join(s))
        p = os.path.join(self.figs, "e3_dist_time_vs_rtt.png")
        if os.path.isfile(p):
            self.fig_ids["e3"] = W.figure(p, 7.0, "E3. Distribution time vs transit RTT, N = 8, "
                                                   "0 % loss; mean ± one standard deviation.")

    # cross-cutting metrics -------------------------------------------------------

    def _common_metrics(self):
        W, D = self.W, self.D
        W.h2("7.4 Tracker latency, transit utilisation and integrity")
        s = []
        lat = [(e, c, D.get(e, c, "p2p", "tracker_latency_ms_mean")[0],
                D.get(e, c, "p2p", "tracker_latency_ms_p95")[0])
               for e in cond_mod.EXPERIMENTS for c in D_conds(D, e)]
        lat = [x for x in lat if x[2] is not None]
        if lat:
            lo = min(lat, key=lambda x: x[2])
            hi = max(lat, key=lambda x: x[2])
            p95 = max(lat, key=lambda x: x[3] if x[3] is not None else -1)
            s.append("Mean announce latency in P2P cells ranged from %s ms (%s) to %s ms (%s); "
                     "the largest p95 was %s ms (%s)." % (
                         f(lo[2]), self._label(lo[0], lo[1]), f(hi[2]), self._label(hi[0], hi[1]),
                         f(p95[3]), self._label(p95[0], p95[1])))
            e1 = [(D.n_of("E1", c), D.mean("E1", c, "p2p", "tracker_latency_ms_mean"))
                  for c in D.conds("E1")]
            e1 = [x for x in e1 if x[1] is not None]
            if len(e1) >= 2:
                s.append("In E1 it went from %s ms at N = %d to %s ms at N = %d, %s." % (
                    f(e1[0][1]), e1[0][0], f(e1[-1][1]), e1[-1][0],
                    "rising with N" if e1[-1][1] > e1[0][1] * 1.1 else "with no clear growth"))
            e3 = [(2 * D.cond_by_id[("E3", c)]["delay_ms"],
                   D.mean("E3", c, "p2p", "tracker_latency_ms_mean")) for c in D_conds(D, "E3")]
            e3 = [x for x in e3 if x[1] is not None]
            if len(e3) >= 2:
                s.append("In E3 it was %s ms at %d ms RTT and %s ms at %d ms; only LAN C "
                         "announces cross the delayed link, so the all-peer mean shows only part "
                         "of the added RTT." % (
                             f(e3[0][1]), e3[0][0], f(e3[-1][1]), e3[-1][0]))
        ut = [(D.n_of("E1", c), D.mean("E1", c, "p2p", "transit_util_pct"),
               D.mean("E1", c, "cs", "transit_util_pct")) for c in D.conds("E1")]
        ut = [x for x in ut if x[1] is not None and x[2] is not None]
        if ut:
            n_, p_, c_ = ut[-1]
            s.append("At N = %d the transit carried %s %% of its capacity in P2P against %s %% "
                     "in CS: %s" % (
                         n_, f(p_), f(c_),
                         "only the LAN C clients' downloads cross it in CS, while P2P pieces flow "
                         "between all subnets both ways." if p_ > c_ else
                         "P2P did not load the transit more than CS."))
        tot = sum(v["included"] for v in D.cells.values())
        ok = sum(v["files_ok"] for v in D.cells.values())
        hf = int(sum(v["hash_failures"] for v in D.cells.values()))
        if tot:
            s.append("Integrity held in %s: all outputs verified in %d of %d included runs, "
                     "with %d piece hash failures." % (
                         "every run" if ok == tot else "most runs", ok, tot, hf))
        W.body(" ".join(s))

    def _expected_vs_measured(self):
        W, D, k = self.W, self.D, self.k
        W.h2("7.5 Expected outcomes and what we measured")
        rows = []
        n = k.get("nmax_both")
        if n:
            sp = k["speedup"]
            if n == 16:
                verdict = ("met" if sp >= 0.8 * k["bound_speedup"] else
                           ("partly" if sp > 1 else "not met"))
            else:
                verdict = "no data (N = 16 missing)"
            rows.append(["P2P about 5 times faster than CS at N = 16 (bound ratio)",
                         "%s times at N = %d (bounds: %s)" % (f(sp, 2), n,
                                                               f(k["bound_speedup"], 2)),
                         verdict])
        rr = [k["ratios"][("p2p", n_)] for n_, _, _ in k["e1_p2p"]]
        rc = [k["ratios"][("cs", n_)] for n_, _, _ in k["e1_cs"]]
        allr = rr + rc
        if allr:
            ex_lo, ex_hi = (min(allr) - 1) * 100, (max(allr) - 1) * 100
            inside = all(1.10 <= r <= 1.25 for r in allr)
            below = all(r <= 1.25 for r in allr)
            rows.append(["Measured times 10–25 % above the bounds",
                         "E1: %s to %s %% above (P2P %s–%s, CS %s–%s)" % (
                             f(ex_lo, 0), f(ex_hi, 0), f(min(rr), 2) if rr else "–",
                             f(max(rr), 2) if rr else "–", f(min(rc), 2) if rc else "–",
                             f(max(rc), 2) if rc else "–"),
                         "met" if inside else ("partly" if below or any(
                             1.10 <= r <= 1.25 for r in allr) else "not met")])
        cs = k["e1_cs"]
        if len(cs) >= 3:
            _, _, r2 = linfit([x for x, _, _ in cs], [y for _, y, _ in cs])
            rows.append(["CS time grows linearly with N", "linear fit R² = %s" % f(r2, 3),
                         "met" if r2 >= 0.98 else "partly"])
        p2p = k["e1_p2p"]
        if len(p2p) >= 2:
            g = p2p[-1][1] / p2p[0][1]
            nr = p2p[-1][0] / float(p2p[0][0])
            rows.append(["P2P time grows sublinearly and flattens",
                         "×%s time for ×%s leechers" % (f(g, 2), f(nr, 0)),
                         "met" if g < 0.5 * nr else ("partly" if g < nr else "not met")])
        sh = D.mean("E1", "N16", "p2p", "seed_share_pct")
        if sh is not None:
            rows.append(["Seed upload share about 20 % at N = 16", "%s %%" % f(sh),
                         "met" if abs(sh - 20) <= 5 else "not met"])
        l0 = D.mean("E2", "loss0", "p2p", "dist_time_s")
        l2 = D.mean("E2", "loss2", "p2p", "dist_time_s")
        l5 = D.mean("E2", "loss5", "p2p", "dist_time_s")
        if None not in (l0, l2, l5):
            c2, c5 = pct_change(l0, l2), pct_change(l0, l5)
            rows.append(["Loss: little change at 2 %, clear slowdown at 5 %",
                         "P2P %s %% at 2 %%, %s %% at 5 %%" % (signed(c2), signed(c5)),
                         "met" if abs(c2) < 10 and c5 >= 10 else
                         ("partly" if c5 > c2 else "not met")])
        r0 = D.mean("E3", "rtt20", "p2p", "dist_time_s")
        r2_ = D.mean("E3", "rtt200", "p2p", "dist_time_s")
        if None not in (r0, r2_):
            c = pct_change(r0, r2_)
            rows.append(["Delay: only slow start and announce RTT added (5 requests > BDP)",
                         "P2P %s %% from 20 to 200 ms RTT" % signed(c),
                         "met" if c < 10 else ("partly" if c < 30 else "not met")])
        if self.demo and self.demo.get("integrity"):
            h, b, cc = self.demo["integrity"]
            ch = self.demo.get("churn_verdict", ("?",))[0]
            rows.append(["Swarm finishes after the seed leaves; every corrupt piece caught",
                         "demo: churn %s; %s hash failures, %s bans, %s corrupt outputs" % (
                             ch, h, b, cc),
                         "met" if cc == "0" and ch == "PASS" else "not met"])
        if rows:
            W.table(["Proposal expectation", "Measured", "Verdict"], rows, [8.0, 7.8, 1.6],
                    size=8.5, align=["l", "l", "c"],
                    caption="Proposal expectations (its Section 8) compared with our "
                            "measurements. Each verdict is decided by a fixed threshold on the "
                            "data; for the 10–25 % row, 'met' would need every E1 cell inside "
                            "that band.")

    # -- 8. discussion ------------------------------------------------------

    def _any_pause(self):
        """True when any scanned run (E1 scan or P2P N >= 8) shows a VM pause."""
        return bool((self.pauses and self.pauses["gaps"])
                    or (self.e1_scan and self.e1_scan["gaps"]))

    def _worst_cell_text(self):
        """Why the E1 cell with the largest P2P ratio is the worst, from pauses and seed rate."""
        D, k = self.D, self.k
        rr = [(k["ratios"][("p2p", n_)], n_) for n_, _, _ in k["e1_p2p"]]
        if len(rr) < 2:
            return ""
        ratio, n = max(rr)
        s = ["P2P's worst E1 cell is N = %d, at %s times its bound." % (n, f(ratio, 2))]
        sc = self.e1_scan
        v = sc["by_n"].get(n, {}).get("p2p") if sc else None
        if v and v[1]:
            s.append(("Its one P2P run contains" if v[0] == 1 else
                      "Each of its %d P2P runs contains" % v[0] if v[1] == v[0] else
                      "%d of its %d P2P runs contain" % (v[1], v[0]))
                     + " a VM pause (Section 8.2), %s s %s." % (
                         f(v[3], 1), "in total" if v[0] == 1 else "per run on average"))
        sr = self.seed_rate
        me = sr.get(("p2p", n))
        others = [(nn, sr[("p2p", nn)]) for _, nn in sorted(rr, key=lambda x: x[1])
                  if nn != n and ("p2p", nn) in sr]
        if me is None or not others:
            return " ".join(s)
        slow = me < min(x for _, x in others)
        s.append("The seed is %s: between its first and last PIECE it sent file data at %s "
                 "Mbit/s on average, against %s (its %s Mbit/s cap allows at most %s Mbit/s of "
                 "payload)." % ("also slower here" if slow else "not slower here", f(me),
                                human_list(["%s at N = %d" % (f(x), nn) for nn, x in others]),
                                f(D.u_s, 0), f(D.u_s * MSS / float(WIRE_FRAME))))
        if not slow:
            return " ".join(s)
        s.append("With only %d downloaders the seed serves %d TCP flows, so a stall on any one "
                 "of them leaves its uplink partly idle; with more flows the stalls overlap."
                 % (n, n))
        cid = [c for c in D.conds("E1") if D.n_of("E1", c) == n]
        no_c = bool(cid) and D.mean("E1", cid[0], "p2p", "tput_lan_c_mbps") is None
        s.append("A probable cause, which we could not confirm%s, is that each leecher's %s "
                 "Mbit/s uplink is full with its uploads to other leechers, so the ACKs and "
                 "REQUESTs of its download from the seed wait behind that data in the roughly "
                 "30 kB tbf queue." % (
                     (" because at N = %d no traffic crosses the captured transit link" % n)
                     if no_c else "", f(D.u_i, 0)))
        cs_rate = sr.get(("cs", n))
        if cs_rate is not None and cs_rate > me:
            s.append("In CS mode, where clients upload nothing, the same seed delivered %s "
                     "Mbit/s at N = %d." % (f(cs_rate), n))
        s.append("Putting fq_codel under each host's tbf, or setting `TCP_NOTSENT_LOWAT` on "
                 "peer sockets, should help; we have not tested either.")
        return " ".join(s)

    def discussion(self):
        W, D, k = self.W, self.D, self.k
        W.h1("8. Discussion")
        W.h2("8.1 Why P2P stays above its bound")
        s = []
        pr = self.prefix
        n = k.get("nmax_both") or (k["e1_p2p"][-1][0] if k["e1_p2p"] else None)
        cur = k["ratios"].get(("p2p", n)) if n else None
        if pr:
            b = D.bound(pr["n"], "p2p")
            who = ("%s uploaded nothing at all" % human_list(pr["zero"]) if pr["zero"] else
                   "the least-used leecher, %s, uploaded only %s bytes" % (
                       pr["low_name"], "{:,}".format(int(pr["low_bytes"]))))
            s.append("The first version of the peer downloaded only over connections it had "
                     "dialled itself, choosing sources from its first tracker reply. In a "
                     "development run of that design (E1 N = %d, one run) P2P took %s s, %s "
                     "times the %s s bound. The logs show why: peers that announced late were "
                     "missing from most early peer lists, so few or none dialled them and they "
                     "could not upload; %s." % (pr["n"], f(pr["dist"]), f(pr["dist"] / b, 2),
                                                f(b), who))
        else:
            s.append("The first version of the peer downloaded only over connections it had "
                     "dialled itself, choosing sources from its first tracker reply; peers that "
                     "announced late were missing from most early peer lists, so few dialled "
                     "them and their upload capacity went unused.")
        s.append("The fix was the design in Section 3.3: data flows both ways on every "
                 "connection, complete peers dial out to peers still downloading, and the "
                 "request depth adapts to each connection's delivery rate.")
        if pr:
            now = k["ratios"].get(("p2p", pr["n"]))
            if now is not None:
                s.append("With it, P2P at N = %d measures %s times its bound in this build, "
                         "against %s before." % (pr["n"], f(now, 2),
                                                 f(pr["dist"] / D.bound(pr["n"], "p2p"), 2)))
            elif cur is not None:
                s.append("With it, P2P at N = %d measures %s times its bound in this build "
                         "(N = %d is not in this build)." % (n, f(cur, 2), pr["n"]))
        elif cur is not None:
            s.append("With it, P2P at N = %d measures %s times its bound." % (n, f(cur, 2)))
        s.append("Beyond that, the fluid bound assumes all upload capacity is busy from the first "
                 "instant, whereas a leecher has nothing to upload until its first verified "
                 "piece, whole pieces make the last ones arrive in coarse steps, endgame "
                 "duplicates waste some upload, and TCP needs a few RTTs to fill each new "
                 "connection.")
        W.body(" ".join(s))
        W.body(self._worst_cell_text())
        W.h2("8.2 Measurement artefacts: VM pauses and header overhead")
        s = []
        pz = self.pauses
        pzd = self.prefix_pauses
        sc = self.e1_scan
        eff = MSS / float(WIRE_FRAME)

        def gap_text(z):
            return ("%d gaps of at least %s s, lasting %s to %s s (median %s s)%s and covering "
                    "%s %% of the distribution time" % (
                        len(z["gaps"]), f(PAUSE_GAP_S, 1), f(z["min_gap"], 1), f(z["max_gap"], 1),
                        f(z["median_gap"], 1),
                        (", recurring every %s s (median spacing)" % f(z["median_spacing"], 1)
                         if z["median_spacing"] else ""), f(z["frac"] * 100, 1)))
        dev = (" The earlier development run had %s." % gap_text(pzd)) if pzd and pzd["gaps"] else ""
        if sc and sc["gaps"]:
            hits, clean, scanned = [], [], 0
            for n_, modes in sc["by_n"].items():
                sca = sum(v[0] for v in modes.values())
                h = sum(v[1] for v in modes.values())
                scanned += sca
                if h:
                    hits.append("N = %d (%d of %d run%s)" % (n_, h, sca, "" if sca == 1 else "s"))
                else:
                    clean.append(str(n_))
            cs_ns = [n_ for n_, modes in sc["by_n"].items() if "cs" in modes]
            s.append("WSL2 can freeze the whole VM, which shows up as a gap of %s s or more in "
                     "every log at once. We scanned the %d E1 runs whose logs are dense enough "
                     "to show one (all P2P runs%s) and found %d gaps of %s to %s s, at %s%s. A "
                     "pause stops every host at once and a token bucket cannot bank more than "
                     "one burst, so paused time is added to the transfer.%s" % (
                         f(PAUSE_GAP_S, 1), scanned,
                         (", and CS runs up to N = %d" % max(cs_ns)) if cs_ns else "",
                         len(sc["gaps"]), f(min(sc["gaps"]), 1), f(max(sc["gaps"]), 1),
                         human_list(hits),
                         ("; there were none at N = %s" % human_list(clean)) if clean else "",
                         dev))
        elif pz and pz["gaps"]:
            s.append("WSL2 can freeze the whole VM, which shows up as a gap in every log at once: "
                     "in the %d P2P runs with N ≥ 8, where the swarm logs several events per "
                     "second, there were %s. A pause stops every host at once and a token bucket "
                     "cannot bank more than one burst, so paused time is added to the transfer."
                     % (pz["runs"], gap_text(pz)))
        elif pz:
            s.append("WSL2 can freeze the whole VM, which shows up as a gap in every log at once. "
                     "No such gap of %s s or more occurred in the %d P2P runs with N ≥ 8 of this "
                     "build, so VM pauses do not affect those numbers.%s" % (
                         f(PAUSE_GAP_S, 1), pz["runs"], dev))
        s.append("Header overhead is a floor the bound ignores: tbf counts whole Ethernet "
                 "frames, and a full-size segment carries %d payload bytes in a %d-byte frame "
                 "(Ethernet 14 + IP 20 + TCP with timestamps 32), so at most %s %% of a shaped "
                 "link carries file data and a perfect transfer takes %s times the bound." % (
                     MSS, WIRE_FRAME, f(eff * 100, 1), f(1 / eff, 3)))
        csn = k["e1_cs"][-1] if k["e1_cs"] else None
        if csn and pz and pz.get("frac") is not None:
            nn, mm, _ = csn
            paused = bool(pz["gaps"])
            corrected = mm * (1 - pz["frac"]) if paused else mm
            floor = D.bound(nn, "cs") / eff
            diff = (corrected / floor - 1) * 100
            what = "pauses and header overhead account" if paused else "header overhead accounts"
            if abs(diff) <= 2:
                verdict = "%s for nearly all of CS's excess over D_{cs}" % what
            elif abs(diff) <= 6:
                verdict = "%s for most of CS's excess over D_{cs}" % what
            else:
                verdict = "a clear residual remains beyond %s" % (
                    "pauses and header overhead" if paused else "header overhead")
            if paused:
                s.append("For CS at N = %d, removing the same pause fraction from the measured "
                         "%s s leaves %s s against an overhead-adjusted bound of %s s (%s %%): "
                         "%s." % (nn, f(mm), f(corrected), f(floor), signed(diff), verdict))
            else:
                s.append("CS at N = %d measured %s s against an overhead-adjusted bound of %s s "
                         "(%s %%): %s." % (nn, f(mm), f(floor), signed(diff), verdict))
        W.body(" ".join(s))
        W.h2("8.3 Delay, shallow queues and loss recovery")
        s = []
        r0 = D.mean("E3", "rtt20", "p2p", "dist_time_s")
        r2 = D.mean("E3", "rtt200", "p2p", "dist_time_s")
        c0 = D.mean("E3", "rtt20", "cs", "dist_time_s")
        c2 = D.mean("E3", "rtt200", "cs", "dist_time_s")
        s.append("With `use_tbf=True` Mininet installs `tbf ... burst 15000 latency <120/bw>ms`: "
                 "about 15 kB of queue plus a 15 kB burst per shaped port whatever the rate, far "
                 "below the bandwidth-delay product at long RTTs. We kept Mininet's default.")
        rt = D.mean("E3", "rtt200", "p2p", "retrans_pct")
        if rt is not None and rt < 0.01:
            s.append("In our E3 runs that queue did not overflow: at 200 ms RTT the transit "
                     "captures show %s %% of TCP bytes retransmitted, so the extra time is not loss. "
                     "P2P moves the file as many short piece transfers over many connections, and at "
                     "a long RTT each connection needs more round trips to grow its congestion "
                     "window (slow start), while client-server is one long saturated transfer per "
                     "leecher whose window ramps up once." % f(rt, 3))
        else:
            s.append("After a queue overflow a flow crossing the transit cannot keep its shaped "
                     "link busy while its window regrows, so time can grow with RTT even at 0 %% "
                     "configured loss; at 200 ms RTT the transit captures show %s %% of TCP bytes "
                     "retransmitted." % (f(rt, 3) if rt is not None else "n/a"))
        if None not in (r0, r2, c0, c2):
            pr_ = pct_change(r0, r2)
            pc_ = pct_change(c0, c2)
            if abs(pr_ - pc_) <= 3:
                how = "both modes suffer about equally."
            elif pr_ < pc_:
                how = ("P2P suffers less, which fits most of its connections staying inside "
                       "LANs A and B and requests shifting to faster connections.")
            else:
                how = ("P2P suffers more, which fits every LAN C peer's downloads and uploads "
                       "crossing the delayed link.")
            s.append("In our data 200 ms RTT cost P2P %s %% and CS %s %%: %s" % (
                signed(pr_), signed(pc_), how))
        l0 = D.mean("E2", "loss0", "p2p", "dist_time_s")
        l5 = D.mean("E2", "loss5", "p2p", "dist_time_s")
        k0 = D.mean("E2", "loss0", "cs", "dist_time_s")
        k5 = D.mean("E2", "loss5", "cs", "dist_time_s")
        if None not in (l0, l5, k0, k5):
            fid = self.fig_ids.get("05_transit_retransmissions.png")
            s.append("At 5 %% loss (P2P %s %%, CS %s %%) most losses are recovered by fast "
                     "retransmission%s, but each one halves the window, and with shallow queues "
                     "the shaped link idles until the window regrows." % (
                         signed(pct_change(l0, l5)), signed(pct_change(k0, k5)),
                         " (Figure %d)" % fid if fid else ""))
        W.body(" ".join(s))
        W.h2("8.4 Limitations and threats to validity")
        W.bullets([
            "**One emulated machine.** All hosts share one kernel and %s; CPU contention%s "
            "can inflate absolute times, which may be lower on native Linux. Both modes run "
            "interleaved on the same machine, so the comparison between them is more reliable "
            "than the absolute values." % (
                ("%s logical CPUs" % D.common_meta("cpu_count")) if D.common_meta("cpu_count")
                else "the machine's CPUs",
                " and VM pauses" if self._any_pause() else ""),
            "**Few runs, simple model.** With %d runs per cell the standard deviation is only "
            "a rough estimate, so we report differences inside the spread as such. The bounds "
            "are fluid-model floors: ratios above 1 are expected, and we did not tune towards "
            "them." % self.args.runs_per_cell,
            "**Scope.** One 50 MiB file, fixed per-class caps, no tit-for-tat %s, NAT or "
            "heterogeneous peers. Transit utilisation includes some tracker traffic." %
            cite("cohen"),
        ])

    # -- 9. demo ------------------------------------------------------------

    def demo_section(self):
        W = self.W
        W.h1("9. Live Demonstration (Proof of Concept)")
        dm = self.demo
        base = ("`make demo` is an 8-step scripted demo on the full topology: routing evidence, "
                "manifest, tracker and seed, an 8-leecher swarm with a live progress table, an "
                "integrity test, a churn test, sha256sum of every output, and the CS baseline on "
                "the same hosts.")
        if not dm:
            W.body(base + " No demo transcript was found for this build.")
            return
        s = [base + " The numbers are from the run on %s (results/demo/%s)." % (
            dm.get("stamp") or "record", os.path.basename(dm["log"]))]
        if dm.get("p2p") and dm.get("cs"):
            p, c = dm["p2p"], dm["cs"]
            s.append("The swarm finished in %s s (%s times its %s s bound) and the CS baseline "
                     "in %s s (%s times %s s), so P2P was %s times faster." % (
                         p[0], p[2], p[1], c[0], c[2], c[1], f(float(c[0]) / float(p[0]), 2)))
        W.body(" ".join(s))
        items = []
        if dm.get("corrupt") and dm.get("integrity"):
            who, sent, bad = dm["corrupt"]
            h, b, cc = dm["integrity"]
            items.append("**Integrity.** %s ran as a second seed flipping one byte in about 30 %% "
                         "of the PIECEs it sent: %s PIECEs, %s corrupted. The receivers logged %s "
                         "hash failures and %s bans, re-fetched each piece elsewhere, and %s "
                         "output files were corrupt." % (who, sent, bad, h, b, cc))
        if dm.get("seed_exit") or dm.get("kill"):
            t = []
            if dm.get("seed_exit"):
                ts, reason, up, conf = dm["seed_exit"]
                t.append("The seed, limited to one file's worth of upload, left at t = %s s "
                         "after uploading %s bytes, once other peers advertised all %s pieces" %
                         (ts, "{:,}".format(int(up)), conf))
            if dm.get("kill"):
                t.append("%s were then killed with SIGKILL (pieces held: %s), chosen so the "
                         "survivors still held all %s pieces" % (dm["kill"][0], dm["kill"][1],
                                                                  dm["kill"][2]))
            if dm.get("expired"):
                t.append("the tracker expired both %s s after the kill (expiry %s s, reaper "
                         "every 5 s)" % (dm["expired"][0],
                                         dm["expiry"][0] if dm.get("expiry") else "30"))
            if dm.get("survivors"):
                t.append("survivors %s all completed with verified files (distribution time "
                         "%s s)" % (dm["survivors"][0], dm["survivors"][1]))
            items.append("**Churn.** " + "; ".join(t) + ".")
        if dm.get("sha"):
            items.append("**Reassembly.** sha256sum of %s outputs (steps 4, 5 and the churn "
                         "survivors) against the original: %s mismatches." % dm["sha"])
        W.bullets(items)

    # -- 10-12 --------------------------------------------------------------

    def conclusion(self):
        W, D, k = self.W, self.D, self.k
        W.h1("10. Conclusion")
        s = ["We built a BitTorrent-style swarm and a client-server baseline and compared them "
             "on a routed Mininet topology."]
        n = k.get("nmax_both")
        if n:
            cs, p2p = k["e1_cs"], k["e1_p2p"]
            grew_slower = None
            if len(cs) >= 2 and len(p2p) >= 2:
                grew_slower = (p2p[-1][1] / p2p[0][1]) < (cs[-1][1] / cs[0][1])
            s.append("At N = %d the swarm was %s times faster than client-server, against %s in "
                     "the bounds%s." % (
                         n, f(k["speedup"], 2), f(k["bound_speedup"], 2),
                         ", and P2P time grew more slowly with N than CS time, as the scaling "
                         "law of Section 1 predicts" if grew_slower else
                         ("" if grew_slower is None else
                          ", although P2P time did not grow more slowly than CS time over the "
                          "measured range")))
        s.append("Section 8 explains the remaining gap to the bounds by measured effects (%s) "
                 "and by protocol mechanics (piece granularity, TCP dynamics)."
                 % ("VM pauses, header overhead" if self._any_pause()
                    else "header overhead"))
        dm = self.demo
        if dm and dm.get("integrity") and dm.get("churn_verdict"):
            ok = dm["integrity"][2] == "0" and dm["churn_verdict"][0] == "PASS"
            s.append("In the demo, %s." % (
                "integrity checks caught every corrupted piece and the swarm finished after its "
                "seed left and two peers were killed" if ok else
                "the integrity or churn check did not pass; see Section 9"))
        s.append("Next steps would be sub-piece requests with CANCEL to shorten the endgame, "
                 "tit-for-tat choking, and re-running the matrix on native Linux %s." % (
                     "to remove the WSL2 pauses" if self._any_pause()
                     else "to confirm the absolute times outside WSL2"))
        W.body(" ".join(s))

    def ai_disclosure(self):
        W = self.W
        W.h1("11. Team Contributions and ")
        W.body("The work was split by functional feature, as planned in the proposal. Each "
               "member is responsible for the components below.")
        W.table(["Member", "Roll No.", "Components"],
                [[n, r, CONTRIBUTIONS[n]] for n, r in TEAM], [4.2, 2.4, 10.0], size=9)
        W.body("Claude Code was used to generate the test suite, the report generator "
               "(`docs/make_report.py`), and this documentation based on our written "
               "specifications. For the proposal, Claude was used for background research "
               "and Gemini was used to generate the equation image.")

    def references(self):
        W = self.W
        W.h1("12. References")
        for i, txt in enumerate(REFS.values(), 1):
            p = W.para("[%d] %s" % (i, txt), size=8.5, after=0)
            p.paragraph_format.left_indent = Cm(0.7)
            p.paragraph_format.first_line_indent = Cm(-0.7)

    # -- build --------------------------------------------------------------

    def build(self, out):
        self.title()
        self.abstract()
        self.introduction()
        self.architecture()
        self.protocol()
        self.implementation()
        self.captures()
        self.methodology()
        self.results()
        self.discussion()
        self.demo_section()
        self.conclusion()
        self.ai_disclosure()
        self.references()
        cp = self.W.doc.core_properties
        cp.title = "CS3001 Project 1 Technical Report: P2P File Distribution"
        cp.author = ", ".join(n for n, _ in TEAM)
        cp.subject = "Built from %s (%d runs)" % (os.path.basename(
            os.path.normpath(self.D.results_dir)), self.D.n_runs)
        cp.created = cp.modified = datetime.datetime.now()
        cp.last_modified_by = cp.author
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        self.W.doc.save(out)
        self.W.close()


def D_conds(D, exp):
    return D.conds(exp)


def latest_demo_log():
    logs = sorted(glob.glob(os.path.join(REPO, "results", "demo", "demo_*.log")))
    return logs[-1] if logs else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", default="results",
                    help="results directory with summary.csv, results.csv, summary_table.md, "
                         "figures/ and raw/ (relative paths are taken from the repo root)")
    ap.add_argument("--out", default=os.path.join("docs", "report.docx"))
    ap.add_argument("--demo-log", default=None, help="demo transcript (default: newest)")
    ap.add_argument("--prefix-run", default=os.path.join("results", "first_design", "E1", "N16",
                                                         "p2p", "run1"),
                    help="run directory of the first-design development run (optional)")
    ap.add_argument("--tests-count", type=int, default=None,
                    help="number of tests collected by pytest")
    ap.add_argument("--tests-file", default=None,
                    help="file holding `pytest --collect-only -q` output")
    ap.add_argument("--runs-per-cell", type=int, default=3)
    args = ap.parse_args(argv)

    def rp(p):
        return p if p is None or os.path.isabs(p) else os.path.join(REPO, p)
    args.results = rp(args.results)
    args.out = rp(args.out)
    args.prefix_run = rp(args.prefix_run)
    args.tests_file = rp(args.tests_file)
    args.demo_log = rp(args.demo_log) if args.demo_log else latest_demo_log()
    rep = Report(args)
    rep.build(args.out)
    for w in rep.D.warnings:
        print("warning:", w, file=sys.stderr)
    print("wrote %s (%d figures, %d tables; %d runs, %d included, complete matrix: %s)" % (
        args.out, rep.W.fig_n, rep.W.tab_n, rep.D.n_runs, rep.D.n_included,
        rep.D.is_complete()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
