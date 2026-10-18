"""Per-run metrics, results.csv, summary.csv and summary_table.md (spec Section 10.3).

Usage (from the repo root)::

    python3 -m experiments.analyze --results results/ [--raw results/raw]
                                   [--no-tshark] [--tshark /usr/bin/tshark] [--jobs 4]

Every run directory ``<raw>/<exp>/<cond_id>/<mode>/run<k>/`` that holds a
``meta.json`` becomes exactly one row of ``results.csv``, whatever its status;
``included`` is true only for runs whose meta status is ``ok`` and whose logs
show every leecher completing. ``summary.csv`` aggregates included runs only.

Definitions (all timestamps are ``time.time()`` values from the logs):

* Leechers are the names in ``meta["leechers"]`` (name -> IP); each one's log is
  ``<name>.jsonl`` in the run directory.
* Per-leecher elapsed time is ``complete.ts - start.ts`` taken from the log
  timestamps, not the logged ``complete.elapsed_s``. Using timestamps puts the
  peer and the client-server client on the same ruler as ``dist_time_s``
  regardless of where each program starts its own stopwatch.
* ``dist_time_s`` = max(complete ts) - min(start ts) over the leechers; NaN
  unless every leecher completed (a timeout is a failed run, not a short one).
* Per-leecher throughput = file_size * 8 / elapsed / 1e6 (Mbps), over the
  leechers that completed; ``tput_lan_*`` are means per subnet (NaN for a LAN
  with no completed leecher, e.g. LAN C at N = 2).
* ``seed_share_pct`` = bytes received from ``meta["seed_ip"]`` / all bytes
  received by leechers * 100. Each leecher contributes its
  ``complete.bytes_by_source_ip`` when it has one, otherwise the sum of its
  ``piece_recv.bytes`` by ``from_ip`` (so a leecher that never completed still
  counts what it did receive). In cs mode this is 100 by construction.
* ``transit_tput_mbps`` = (tx + rx byte delta of the transit interface) * 8 /
  ``dist_time_s`` / 1e6. The window is the distribution time, not the harness
  start/end times: nearly all transit bytes move during the distribution, so
  this is the average transit rate while the file was being distributed. The
  counters are read before the tracker starts and after the last leecher
  completes, so they also include a little tracker/teardown traffic.
  ``transit_util_pct`` = transit_tput_mbps / transit_rate_mbps * 100. netem's
  rate applies per direction, so tx + rx can in principle exceed 100 %.
* Tracker latency = ``announce_recv.latency_ms`` of every successful announce
  (no ``error`` field) from the leechers and the seed; p95 by numpy's default
  linear-interpolation percentile.
* ``retrans_pct`` = 100 * sum(tcp.len of packets tshark flags
  ``tcp.analysis.retransmission``) / sum(tcp.len of all TCP packets) in
  ``transit.pcap``, computed in one tshark pass. tshark derives tcp.len from the
  IP total length, so the ``-s 96`` truncated capture gives the same sums as a
  full capture (checked on tests/fixtures/retrans_s96.pcap against a
  simultaneous full-snaplen capture: identical). The capture tap sits after the
  netem qdisc, so packets netem drops are never in the pcap; the percentage is
  retransmitted bytes as a share of the bytes that crossed the link. Results
  are cached per run in ``retrans.json`` keyed by the pcap size and mtime.
* Bounds (Kurose & Ross 2.5) with F = file_size * 8 bits:
  D_cs = max(N F / u_s, F / d_min); D_p2p = max(F / u_s, F / d_min, N F / (u_s + N u_i)).
"""
import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from common.addressing import DOWNLOAD_MBPS, SEED, TRANSIT_MBPS, UPLOAD_MBPS, lan_of_ip
from common.logutil import read_events
from experiments.conditions import MODES, condition_order, get_condition

NAN = float("nan")

RESULT_COLUMNS = [
    "exp", "cond_id", "mode", "run", "n", "delay_ms", "loss_pct", "x_value", "x_label",
    "rng_seed", "status", "included", "dist_time_s", "mean_peer_tput_mbps",
    "min_peer_tput_mbps", "tput_lan_a_mbps", "tput_lan_b_mbps", "tput_lan_c_mbps",
    "seed_share_pct", "transit_tput_mbps", "transit_util_pct", "tracker_latency_ms_mean",
    "tracker_latency_ms_p95", "retrans_pct", "hash_failures", "all_files_ok", "n_complete",
    "bound_cs_s", "bound_p2p_s", "file_size", "u_s_mbps", "u_i_mbps", "d_min_mbps",
    "transit_rate_mbps", "note",
]

# Per-run measurements that summary.csv reports as <metric>_mean and <metric>_std.
METRICS = [
    "dist_time_s", "mean_peer_tput_mbps", "min_peer_tput_mbps", "tput_lan_a_mbps",
    "tput_lan_b_mbps", "tput_lan_c_mbps", "seed_share_pct", "transit_tput_mbps",
    "transit_util_pct", "tracker_latency_ms_mean", "tracker_latency_ms_p95", "retrans_pct",
    "hash_failures", "all_files_ok", "n_complete",
]

# Columns that are constant within a (exp, cond_id, mode) cell and copied into summary.csv.
CELL_COLUMNS = [
    "n", "delay_ms", "loss_pct", "x_value", "x_label", "file_size", "u_s_mbps",
    "u_i_mbps", "d_min_mbps", "transit_rate_mbps", "bound_cs_s", "bound_p2p_s",
]

EXP_TITLES = {"E1": "E1 Scaling", "E2": "E2 Transit loss", "E3": "E3 Transit delay"}

_NODE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_RUN_DIR = re.compile(r"^run(\d+)$")
_PCAP_NAME = "transit.pcap"
_RETRANS_CACHE = "retrans.json"
_TSHARK_FILTER = "tcp && !icmp"
_TSHARK_TIMEOUT_S = 900


# ---------------------------------------------------------------------------
# small helpers

def _number(value) -> Optional[float]:
    """value as a finite float, or None for missing, bool, non-numeric or non-finite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def _regular_file(run_dir: str, name: str) -> Optional[str]:
    """Path of run_dir/name if it is a regular file (symlinks refused), else None."""
    path = os.path.join(run_dir, name)
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    return path


def _mean(values: List[float]) -> float:
    return float(np.mean(values)) if values else NAN


def bounds(n, file_size, u_s_mbps=UPLOAD_MBPS["seed"], u_i_mbps=UPLOAD_MBPS["leecher"],
           d_min_mbps=DOWNLOAD_MBPS):
    # type: (float, float, float, float, float) -> Tuple[float, float]
    """(D_cs, D_p2p) lower bounds in seconds for n leechers and a file of file_size bytes."""
    f_bits = float(file_size) * 8
    u_s, u_i, d_min = u_s_mbps * 1e6, u_i_mbps * 1e6, d_min_mbps * 1e6
    d_cs = max(n * f_bits / u_s, f_bits / d_min)
    d_p2p = max(f_bits / u_s, f_bits / d_min, n * f_bits / (u_s + n * u_i))
    return d_cs, d_p2p


# ---------------------------------------------------------------------------
# run discovery and log reading

def discover_runs(raw_dir: str) -> List[str]:
    """Run directories <raw>/<exp>/<cond>/<mode>/run<k> containing meta.json.

    Only real directories are walked (symlinks are not followed), so nothing
    outside raw_dir is ever read.
    """
    def subdirs(path):
        try:
            entries = sorted(os.scandir(path), key=lambda e: e.name)
        except OSError:
            return []
        return [e.path for e in entries if e.is_dir(follow_symlinks=False)]

    runs = []
    for exp_dir in subdirs(raw_dir):
        for cond_dir in subdirs(exp_dir):
            for mode_dir in subdirs(cond_dir):
                for run_dir in subdirs(mode_dir):
                    if _RUN_DIR.match(os.path.basename(run_dir)) and \
                            _regular_file(run_dir, "meta.json"):
                        runs.append(run_dir)
    return runs


def _load_node_log(run_dir: str, name: str) -> Tuple[List[dict], Optional[str]]:
    """Events of <name>.jsonl and a problem description (None when fine)."""
    if not isinstance(name, str) or not _NODE_NAME.match(name):
        return [], "invalid node name %r" % (name,)
    path = _regular_file(run_dir, name + ".jsonl")
    if path is None:
        return [], "%s.jsonl missing" % name
    try:
        return read_events(path), None
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return [], "%s.jsonl unreadable (%s)" % (name, exc.__class__.__name__)


class LeecherLog(object):
    """What one leecher's log says, gathered in a single pass over its events."""

    def __init__(self, events: List[dict]):
        self.start_ts = None  # type: Optional[float]
        self.complete = None  # type: Optional[dict]
        self.piece_bytes = defaultdict(float)  # type: Dict[str, float]
        self.hash_failures = 0
        self.latencies = []  # type: List[float]
        for ev in events:
            kind = ev.get("event")
            if kind == "announce_recv":
                self.latencies.extend(announce_latencies([ev]))
            elif kind == "start" and self.start_ts is None:
                self.start_ts = _number(ev.get("ts"))
            elif kind == "complete" and self.complete is None and _number(ev.get("ts")) is not None:
                self.complete = ev
            elif kind == "piece_recv":
                size = _number(ev.get("bytes"))
                if size is not None:
                    self.piece_bytes[str(ev.get("from_ip"))] += size
            elif kind == "hash_fail":
                self.hash_failures += 1

    @property
    def complete_ts(self) -> Optional[float]:
        return _number(self.complete.get("ts")) if self.complete else None

    @property
    def elapsed_s(self) -> Optional[float]:
        """complete.ts - start.ts, or None when either is missing or not positive."""
        if self.start_ts is None or self.complete_ts is None:
            return None
        elapsed = self.complete_ts - self.start_ts
        return elapsed if elapsed > 0 else None

    def bytes_by_source(self) -> Dict[str, float]:
        """complete.bytes_by_source_ip when logged, else piece_recv bytes summed by from_ip."""
        if self.complete and isinstance(self.complete.get("bytes_by_source_ip"), dict):
            out = {}
            for ip, size in self.complete["bytes_by_source_ip"].items():
                size = _number(size)
                if size is not None:
                    out[str(ip)] = size
            return out
        return dict(self.piece_bytes)


def announce_latencies(events: List[dict]) -> List[float]:
    """latency_ms of every successful announce_recv event."""
    out = []
    for ev in events:
        if ev.get("event") == "announce_recv" and not ev.get("error"):
            latency = _number(ev.get("latency_ms"))
            if latency is not None:
                out.append(latency)
    return out


# ---------------------------------------------------------------------------
# retransmissions via tshark

def parse_tshark_fields(text: str) -> Tuple[int, int, int]:
    """(packets, total tcp.len, retransmitted tcp.len) from `-e tcp.len -e tcp.analysis.retransmission`.

    Each line is "<tcp.len>\\t<flag>"; the flag column is non-empty only for
    packets tshark marks as retransmissions. With nested TCP layers tshark
    prints comma-separated values; the outer (first) one is used.
    """
    packets = total = retrans = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        first = fields[0].split(",")[0].strip()
        if not first.isdigit():
            continue
        length = int(first)
        packets += 1
        total += length
        if len(fields) > 1 and fields[1].strip():
            retrans += length
    return packets, total, retrans


def run_tshark(tshark: str, pcap: str) -> Tuple[Optional[Tuple[int, int, int]], Optional[str]]:
    """One tshark pass over pcap: ((packets, total, retrans), note) or (None, error note)."""
    cmd = [tshark, "-n", "-r", pcap, "-Y", _TSHARK_FILTER, "-T", "fields",
           "-e", "tcp.len", "-e", "tcp.analysis.retransmission"]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=_TSHARK_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "tshark failed (%s)" % exc.__class__.__name__
    stderr = proc.stderr.strip()
    note = None
    if proc.returncode != 0:
        # tshark exits 2 when the capture's last packet was cut short (tcpdump
        # stopped mid-write); every packet before it was read and is valid.
        if "cut short" not in stderr and "middle of a packet" not in stderr:
            first_line = stderr.splitlines()[0] if stderr else "exit %d" % proc.returncode
            return None, "tshark failed: %s" % first_line[:200]
        note = "pcap ends mid-packet; counted the packets before it"
    return parse_tshark_fields(proc.stdout), note


def retrans_for_run(run_dir: str, tshark: str) -> Tuple[float, Optional[str]]:
    """(retrans_pct, note) for a run, using and refreshing run_dir/retrans.json."""
    pcap = _regular_file(run_dir, _PCAP_NAME)
    if pcap is None:
        return NAN, "transit.pcap missing"
    stat = os.stat(pcap)
    key = {"pcap_size": stat.st_size, "pcap_mtime_ns": stat.st_mtime_ns}
    cache_path = os.path.join(run_dir, _RETRANS_CACHE)
    cached = _read_retrans_cache(cache_path, key)
    if cached is not None:
        packets, total, retrans, note = cached
    else:
        counts, note = run_tshark(tshark, pcap)
        if counts is None:
            return NAN, note
        packets, total, retrans = counts
        _write_retrans_cache(cache_path, dict(key, packets=packets, total_tcp_bytes=total,
                                              retrans_tcp_bytes=retrans, note=note))
    if total <= 0:
        return NAN, "no TCP payload in transit.pcap"
    return 100.0 * retrans / total, note


def _write_retrans_cache(path: str, record: dict) -> None:
    """Atomically replace path with record. A fresh O_EXCL temp file plus os.replace never
    writes through a symlink planted at path. Failure only costs a tshark re-run next time."""
    try:
        fd, tmp = tempfile.mkstemp(prefix=".retrans-", suffix=".tmp", dir=os.path.dirname(path))
    except OSError:
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)
        os.replace(tmp, path)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _read_retrans_cache(path: str, key: dict):
    """(packets, total, retrans, note) from a cache file matching key, else None."""
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or any(data.get(k) != v for k, v in key.items()):
        return None
    counts = [data.get(k) for k in ("packets", "total_tcp_bytes", "retrans_tcp_bytes")]
    if not all(isinstance(c, int) and not isinstance(c, bool) and c >= 0 for c in counts):
        return None
    if counts[2] > counts[1]:
        return None
    note = data.get("note") if isinstance(data.get("note"), str) else None
    return counts[0], counts[1], counts[2], note


# ---------------------------------------------------------------------------
# one run -> one row

def _identity_from_path(run_dir: str) -> Dict:
    """exp/cond_id/mode/run from the directory names (used when meta.json is unusable)."""
    parts = os.path.normpath(run_dir).split(os.sep)
    match = _RUN_DIR.match(parts[-1])
    return {"exp": parts[-4], "cond_id": parts[-3], "mode": parts[-2],
            "run": int(match.group(1)) if match else None}


def _load_meta(run_dir: str) -> Tuple[Optional[dict], Optional[str]]:
    try:
        with open(os.path.join(run_dir, "meta.json"), "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return None, "meta.json unreadable (%s)" % exc.__class__.__name__
    if not isinstance(meta, dict):
        return None, "meta.json is not an object"
    return meta, None


def _condition_fields(row: Dict, meta: dict) -> None:
    """n, delay, loss, x from meta, falling back to the condition definition."""
    try:
        cond = get_condition(str(row["exp"]), str(row["cond_id"]))
    except ValueError:
        cond = {}
    for key in ("n", "delay_ms", "loss_pct", "x_value", "x_label"):
        value = meta.get(key, cond.get(key))
        row[key] = value if value is not None else NAN


def _empty_row(identity: Dict) -> Dict:
    row = {c: NAN for c in RESULT_COLUMNS}
    row.update(identity)
    row.update(status="error", included=False, all_files_ok=False, n_complete=0,
               hash_failures=0, x_label="", note="")
    return row


def analyze_run(run_dir: str, retrans: Tuple[float, Optional[str]]) -> Dict:
    """One results.csv row for run_dir; retrans is (retrans_pct, note) from retrans_for_run."""
    identity = _identity_from_path(run_dir)
    row = _empty_row(identity)
    notes = []
    meta, problem = _load_meta(run_dir)
    if meta is None:
        row["note"] = problem
        return row

    for key in ("exp", "cond_id", "mode"):
        if isinstance(meta.get(key), str):
            row[key] = meta[key]
    if _number(meta.get("run")) is not None:
        row["run"] = int(meta["run"])
    _condition_fields(row, meta)
    row["rng_seed"] = meta.get("rng_seed", NAN)
    row["status"] = str(meta.get("status", "error"))
    if meta.get("error"):
        notes.append("harness error: %s" % str(meta["error"])[:200])

    file_size = _number(meta.get("file_size"))
    u_s = _number(meta.get("u_s_mbps")) or float(UPLOAD_MBPS["seed"])
    u_i = _number(meta.get("u_i_mbps")) or float(UPLOAD_MBPS["leecher"])
    d_min = _number(meta.get("d_min_mbps")) or float(DOWNLOAD_MBPS)
    link = _number(meta.get("transit_rate_mbps")) or float(TRANSIT_MBPS)
    row.update(file_size=int(file_size) if file_size is not None else NAN,
               u_s_mbps=u_s, u_i_mbps=u_i, d_min_mbps=d_min, transit_rate_mbps=link)

    leechers = meta.get("leechers")
    if not isinstance(leechers, dict) or not leechers:
        notes.append("meta.json has no leechers")
        leechers = {}
    n = _number(row["n"])
    if n is not None and leechers and int(n) != len(leechers):
        notes.append("meta n=%d but %d leechers listed" % (int(n), len(leechers)))
    if file_size is not None and n is not None:
        row["bound_cs_s"], row["bound_p2p_s"] = bounds(n, file_size, u_s, u_i, d_min)

    logs = {}  # type: Dict[str, LeecherLog]
    for name in sorted(leechers):
        events, problem = _load_node_log(run_dir, name)
        if problem:
            notes.append(problem)
        logs[name] = LeecherLog(events)

    completed = {name: log for name, log in logs.items() if log.elapsed_s is not None}
    row["n_complete"] = len(completed)
    row["hash_failures"] = sum(log.hash_failures for log in logs.values())
    row["all_files_ok"] = bool(logs) and all(
        log.complete is not None and log.complete.get("ok") is True for log in logs.values())

    all_done = bool(logs) and len(completed) == len(logs)
    if all_done:
        row["dist_time_s"] = (max(log.complete_ts for log in logs.values())
                              - min(log.start_ts for log in logs.values()))

    if file_size is not None and completed:
        tputs = {name: file_size * 8 / log.elapsed_s / 1e6 for name, log in completed.items()}
        row["mean_peer_tput_mbps"] = _mean(list(tputs.values()))
        row["min_peer_tput_mbps"] = min(tputs.values())
        by_lan = defaultdict(list)
        for name, tput in tputs.items():
            by_lan[lan_of_ip(str(leechers[name]))].append(tput)
        for lan in ("A", "B", "C"):
            row["tput_lan_%s_mbps" % lan.lower()] = _mean(by_lan.get(lan, []))

    seed_ip = meta.get("seed_ip") if isinstance(meta.get("seed_ip"), str) else SEED[1]
    from_seed = received = 0.0
    for log in logs.values():
        for ip, size in log.bytes_by_source().items():
            received += size
            if ip == seed_ip:
                from_seed += size
    if received > 0:
        row["seed_share_pct"] = 100.0 * from_seed / received

    delta = _transit_delta(meta)
    if delta is None:
        notes.append("transit counters missing or reset")
    elif all_done and row["dist_time_s"] > 0:
        row["transit_tput_mbps"] = delta * 8 / row["dist_time_s"] / 1e6
        row["transit_util_pct"] = row["transit_tput_mbps"] / link * 100

    latencies = [lat for log in logs.values() for lat in log.latencies]
    seed_events, _ = _load_node_log(run_dir, "seed")
    latencies.extend(announce_latencies(seed_events))
    if latencies:
        row["tracker_latency_ms_mean"] = _mean(latencies)
        row["tracker_latency_ms_p95"] = float(np.percentile(latencies, 95))

    row["retrans_pct"], retrans_note = retrans
    if retrans_note:
        notes.append(retrans_note)

    if row["status"] == "ok" and not all_done:
        row["status"] = "incomplete"
        notes.append("meta status ok but only %d of %d leechers completed"
                     % (len(completed), len(logs)))
    row["included"] = row["status"] == "ok"
    row["note"] = "; ".join(notes)
    return row


def _transit_delta(meta: dict) -> Optional[float]:
    """tx+rx byte delta on the transit interface, None if counters are missing or went backwards."""
    before, after = meta.get("transit_bytes_before"), meta.get("transit_bytes_after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        return None
    values = [_number(d.get(k)) for d in (before, after) for k in ("tx", "rx")]
    if any(v is None for v in values):
        return None
    delta = (values[2] + values[3]) - (values[0] + values[1])
    return delta if delta >= 0 else None


# ---------------------------------------------------------------------------
# tables

def _sort_key(exp, cond_id, mode):
    mode_rank = MODES.index(mode) if mode in MODES else len(MODES)
    return (str(exp), condition_order(str(exp), str(cond_id)), str(cond_id), mode_rank, str(mode))


def build_results(rows: List[Dict]) -> pd.DataFrame:
    """results.csv frame: the fixed column order, cells sorted in condition order."""
    rows = sorted(rows, key=lambda r: _sort_key(r["exp"], r["cond_id"], r["mode"])
                  + (r["run"] if isinstance(r["run"], int) else -1,))
    return pd.DataFrame(rows, columns=RESULT_COLUMNS)


def build_summary(results: pd.DataFrame) -> pd.DataFrame:
    """summary.csv frame: one row per (exp, cond_id, mode) over included runs.

    <metric>_mean / <metric>_std (sample std, ddof=1, NaN with one run) skip
    runs where that metric is NaN; n_runs counts included runs and n_failed
    the rest of the cell.
    """
    out = []
    for (exp, cond_id, mode), cell in results.groupby(["exp", "cond_id", "mode"], sort=False):
        good = cell[cell["included"].astype(bool)]
        source = good if len(good) else cell
        rec = {"exp": exp, "cond_id": cond_id, "mode": mode,
               "n_runs": int(len(good)), "n_failed": int(len(cell) - len(good))}
        for col in CELL_COLUMNS:
            rec[col] = source[col].iloc[0]
        for metric in METRICS:
            values = good[metric].astype(float)
            rec[metric + "_mean"] = values.mean()
            rec[metric + "_std"] = values.std(ddof=1)
        out.append(rec)
    out.sort(key=lambda r: _sort_key(r["exp"], r["cond_id"], r["mode"]))
    columns = (["exp", "cond_id", "mode", "n_runs", "n_failed"] + CELL_COLUMNS
               + [m + s for m in METRICS for s in ("_mean", "_std")])
    return pd.DataFrame(out, columns=columns)


_TABLE_METRICS = [
    ("dist_time_s", "Distribution time (s)", 2),
    ("mean_peer_tput_mbps", "Mean peer tput (Mbps)", 2),
    ("min_peer_tput_mbps", "Min peer tput (Mbps)", 2),
    ("seed_share_pct", "Seed share (%)", 1),
    ("transit_util_pct", "Transit util (%)", 1),
    ("tracker_latency_ms_mean", "Tracker latency (ms)", 1),
    ("retrans_pct", "Retrans (%)", 2),
    ("hash_failures", "Hash failures", 1),
]


def _mean_std(mean, std, digits) -> str:
    if pd.isna(mean):
        return "n/a"
    if pd.isna(std):
        return "%.*f" % (digits, mean)
    return "%.*f ± %.*f" % (digits, mean, digits, std)


def summary_table_markdown(summary: pd.DataFrame, results: pd.DataFrame) -> str:
    """The experiment table: per experiment, one row per condition x mode."""
    lines = ["# Experiment results", "",
             "Mean ± sample standard deviation over the included runs of each cell. "
             "Runs = included / total; failed or timed-out runs are listed in results.csv "
             "and excluded here. A single number means one run (no std). Bounds are the "
             "Kurose & Ross Section 2.5 lower bounds.", ""]
    for exp in sorted(summary["exp"].unique()):
        cells = summary[summary["exp"] == exp]
        x_label = str(cells["x_label"].iloc[0])
        lines += ["## %s" % EXP_TITLES.get(exp, exp), ""]
        header = (["Condition", x_label, "Mode", "Runs"] + [t for _, t, _ in _TABLE_METRICS]
                  + ["All files OK", "D_cs bound (s)", "D_p2p bound (s)"])
        lines.append("| " + " | ".join(header) + " |")
        lines.append("|" + "---|" * len(header))
        for _, cell in cells.iterrows():
            runs = results[(results["exp"] == exp) & (results["cond_id"] == cell["cond_id"])
                           & (results["mode"] == cell["mode"])]
            good = runs[runs["included"].astype(bool)]
            ok_files = int(good["all_files_ok"].astype(bool).sum())
            row = [str(cell["cond_id"]), _fmt_x(cell["x_value"]), str(cell["mode"]),
                   "%d/%d" % (cell["n_runs"], cell["n_runs"] + cell["n_failed"])]
            row += [_mean_std(cell[m + "_mean"], cell[m + "_std"], d) for m, _, d in _TABLE_METRICS]
            row += ["%d/%d" % (ok_files, len(good)) if len(good) else "n/a",
                    _mean_std(cell["bound_cs_s"], NAN, 2), _mean_std(cell["bound_p2p_s"], NAN, 2)]
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")
    return "\n".join(lines)


def _fmt_x(value) -> str:
    if pd.isna(value):
        return "n/a"
    return "%g" % float(value)


# ---------------------------------------------------------------------------
# entry point

def analyze(results_dir: str, raw_dir: Optional[str] = None, tshark: Optional[str] = None,
            use_tshark: bool = True, jobs: int = 4, out=None) -> int:
    """Analyze every run under raw_dir and write the three tables into results_dir."""
    out = out or sys.stdout
    raw_dir = raw_dir or os.path.join(results_dir, "raw")
    run_dirs = discover_runs(raw_dir)
    if not run_dirs:
        print("no runs found under %s (expected <exp>/<cond>/<mode>/run<k>/meta.json)" % raw_dir,
              file=out)
        return 1

    if use_tshark:
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
            retrans = list(pool.map(lambda d: retrans_for_run(d, tshark), run_dirs))
    else:
        retrans = [(NAN, "retrans not computed (--no-tshark)")] * len(run_dirs)

    rows = [analyze_run(d, r) for d, r in zip(run_dirs, retrans)]
    results = build_results(rows)
    summary = build_summary(results)

    os.makedirs(results_dir, exist_ok=True)
    results.to_csv(os.path.join(results_dir, "results.csv"), index=False)
    summary.to_csv(os.path.join(results_dir, "summary.csv"), index=False)
    with open(os.path.join(results_dir, "summary_table.md"), "w", encoding="utf-8",
              newline="\n") as f:
        f.write(summary_table_markdown(summary, results))

    _print_console_summary(results, summary, results_dir, use_tshark, out)
    return 0


def _print_console_summary(results, summary, results_dir, use_tshark, out) -> None:
    statuses = Counter(results["status"])
    print("analyzed %d runs (%s) -> %s/{results.csv,summary.csv,summary_table.md}"
          % (len(results), ", ".join("%s %d" % kv for kv in sorted(statuses.items())),
             results_dir), file=out)
    if not use_tshark:
        print("retrans_pct left empty: tshark skipped (--no-tshark)", file=out)
    for _, cell in summary.iterrows():
        print("  %-3s %-7s %-4s dist %s s  (%d ok, %d failed)"
              % (cell["exp"], cell["cond_id"], cell["mode"],
                 _mean_std(cell["dist_time_s_mean"], cell["dist_time_s_std"], 2),
                 cell["n_runs"], cell["n_failed"]), file=out)
    for _, row in results[~results["included"].astype(bool)].iterrows():
        print("  excluded %s/%s/%s/run%s: status %s; %s"
              % (row["exp"], row["cond_id"], row["mode"], row["run"], row["status"],
                 row["note"] or "no detail"), file=out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Compute per-run metrics and summaries.")
    parser.add_argument("--results", default="results", help="results directory (outputs go here)")
    parser.add_argument("--raw", default=None, help="raw run tree (default <results>/raw)")
    parser.add_argument("--no-tshark", action="store_true",
                        help="skip retransmission analysis; retrans_pct is left empty")
    parser.add_argument("--tshark", default=None, help="tshark binary (default: found on PATH)")
    parser.add_argument("--jobs", type=int, default=4, help="parallel tshark processes")
    args = parser.parse_args(argv)

    tshark = None
    if not args.no_tshark:
        tshark = args.tshark or shutil.which("tshark")
        if not tshark or not os.path.isfile(tshark):
            print("tshark not found; install it or pass --no-tshark", file=sys.stderr)
            return 2
    return analyze(args.results, args.raw, tshark, use_tshark=not args.no_tshark, jobs=args.jobs)


if __name__ == "__main__":
    sys.exit(main())
