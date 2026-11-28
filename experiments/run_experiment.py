"""Measurement harness (spec Section 10.2). Run as root from the repo root.

    sudo python3 -m experiments.run_experiment --exp E1 --runs 3 --out results/
    sudo python3 -m experiments.run_experiment --exp all --runs 3 --out results/
    sudo python3 -m experiments.run_experiment --exp E1 --cond N2 --mode cs --runs 1 --out results/dev/

For every (experiment, condition, run, mode) it:

1. runs ``mn -c``, builds a fresh network with ``topo.topo.build_net(N, mode)``
   and installs the transit netem qdisc (always, even for 0 ms / 0 %, so the
   transit is ``rate 100mbit`` in every run); ``tc -s qdisc`` of both transit
   interfaces goes to ``qdisc_before.txt`` and, at the end, ``qdisc_after.txt``;
2. empties ``/tmp/p2p`` (and nothing else) and derives the run's RNG seed with
   ``experiments.conditions.rng_seed_for``; every process gets ``--rng-seed``;
3. reads ``/sys/class/net/r1-eth2/statistics/{tx,rx}_bytes`` inside r1;
4. starts ``tcpdump -i r1-eth2 -s 96 -w transit.pcap`` on r1;
5. p2p: tracker on the tracker host, then the seed; cs: ``cs_server`` on the
   seed host. Once that listens, all N leechers are launched back to back
   (the spread is recorded in ``launch_spread_s``);
6. polls the leechers' logs every 0.5 s (incrementally: each poll reads only
   the bytes appended since the last one) until every leecher has logged
   ``complete`` or the timeout (default 900 s) passes;
7. reads the counters again, stops tcpdump with SIGINT and waits for it so the
   pcap is complete, terminates every process it started (SIGTERM, SIGKILL
   after a grace period), stops the network, checks each output file's
   SHA-256, copies logs, pcap and qdisc files once into
   ``<out>/raw/<exp>/<cond_id>/<mode>/run<k>/`` and writes ``meta.json``.

Logs and the pcap are written to a local directory under ``/tmp/p2p-run``
during the run and copied at the end, so slow I/O on the results file system
(``/mnt/c`` under WSL is 9p) never competes with the measurement.

p2p leechers run with ``--linger 0``: a finished leecher keeps seeding until
the run ends, as BitTorrent clients do and as the Kurose & Ross model assumes
(every peer uploads for the whole distribution). Recorded as
``leecher_linger`` in meta.json.

status in meta.json: ``ok`` only if every leecher logged ``complete``;
``timeout`` if the deadline passed first; ``error`` (with ``error`` set) if
anything else went wrong, e.g. a process died. A failed run is kept, never
dropped, and the harness carries on with the next one. ``--resume`` skips run
directories whose meta.json already says ``ok``.

Result directories are created by root; each run directory (and at the end the
whole ``--out`` tree) is chowned to the owner of the repository directory so
``experiments.analyze`` can run as the normal user.
"""
import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import signal
import stat
import subprocess
import sys
import time
import traceback
from typing import Dict, List, Optional, Sequence, Tuple

from common.addressing import (CS_PORT, DOWNLOAD_MBPS, LEECHERS, PEER_PORT, SEED,
                               TRACKER, TRACKER_PORT, TRANSIT_MBPS, UPLOAD_MBPS,
                               active_leechers)
from experiments.conditions import MODES, get_conditions, rng_seed_for

HARNESS_VERSION = "1.0"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_FILE = os.path.join(REPO, "data", "file50.bin")
MANIFEST_FILE = os.path.join(REPO, "data", "file50.manifest.json")

DATA_ROOT = "/tmp/p2p"          # per-leecher download dirs, emptied before every run
WORK_ROOT = "/tmp/p2p-run"      # per-run local log/pcap staging dirs
TRANSIT_IFACE = "r1-eth2"
COUNTER_PATHS = ("/sys/class/net/%s/statistics/tx_bytes" % TRANSIT_IFACE,
                 "/sys/class/net/%s/statistics/rx_bytes" % TRANSIT_IFACE)

POLL_S = 0.5
LISTEN_TIMEOUT_S = 30.0
TCPDUMP_READY_S = 10.0
TERM_GRACE_S = 15.0
LEECHER_LINGER = 0
# Peer options passed explicitly so the values are pinned in every run's meta.
PEER_OPTIONS = {"max_conns": 4, "pipeline": 5, "max_incoming": 20, "request_timeout": 15}
TCPDUMP_SNAPLEN = 96
TCPDUMP_BUFFER_KIB = 16384

_PROXY_VARS = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")


# ---------------------------------------------------------------------------
# pure helpers (unit tested in tests/test_harness_unit.py)

class LogTail(object):
    """Incremental reader of a JSON-lines log that another process is appending to.

    ``poll()`` reads only the bytes appended since the previous call and returns
    the complete lines among them as parsed events; a partial final line is
    kept until its newline arrives. A missing file is not an error (the writer
    may not have created it yet). Malformed complete lines are counted in
    ``bad_lines`` and skipped.
    """

    def __init__(self, path):
        # type: (str) -> None
        self.path = path
        self._fh = None
        self._buf = b""
        self.bad_lines = 0

    def poll(self):
        # type: () -> List[dict]
        if self._fh is None:
            try:
                self._fh = open(self.path, "rb")
            except (IOError, OSError):
                return []
        chunk = self._fh.read()
        if not chunk:
            return []
        data = self._buf + chunk
        lines = data.split(b"\n")
        self._buf = lines.pop()
        events = []
        for line in lines:
            if not line.strip():
                continue
            try:
                event = json.loads(line.decode("utf-8"))
            except ValueError:
                self.bad_lines += 1
                continue
            if isinstance(event, dict):
                events.append(event)
            else:
                self.bad_lines += 1
        return events

    def close(self):
        # type: () -> None
        if self._fh is not None:
            self._fh.close()
            self._fh = None


def run_rel_dir(exp, cond_id, mode, run):
    # type: (str, str, str, int) -> str
    """raw/<exp>/<cond_id>/<mode>/run<k>, the layout experiments.analyze reads."""
    return os.path.join("raw", exp, cond_id, mode, "run%d" % int(run))


def plan_runs(conditions, modes, runs):
    # type: (Sequence[dict], Sequence[str], int) -> List[Tuple[dict, str, int]]
    """(condition, mode, run) in execution order.

    Within a condition the runs are interleaved across modes (run 1 cs, run 1
    p2p, run 2 cs, ...) so a slow drift in machine load affects both modes alike.
    """
    order = []
    for cond in conditions:
        for run in range(1, runs + 1):
            for mode in modes:
                order.append((cond, mode, run))
    return order


def select_conditions(exp, cond_id=None):
    # type: (str, Optional[str]) -> List[dict]
    conds = get_conditions(exp)
    if cond_id is not None:
        conds = [c for c in conds if c["cond_id"] == cond_id]
        if not conds:
            raise ValueError("no condition %r in experiment %r" % (cond_id, exp))
    return conds


def tracker_argv(python, log, rng_seed):
    # type: (str, str, int) -> List[str]
    return [python, "-m", "tracker.tracker", "--host", "0.0.0.0", "--port", str(TRACKER_PORT),
            "--log", log, "--name", TRACKER[0], "--rng-seed", str(rng_seed)]


def peer_base_argv(python, manifest, log, name, rng_seed):
    # type: (str, str, str, str, int) -> List[str]
    return [python, "-m", "peer.peer", "--manifest", manifest,
            "--tracker", "http://%s:%d" % (TRACKER[1], TRACKER_PORT),
            "--port", str(PEER_PORT), "--log", log, "--name", name,
            "--max-conns", str(PEER_OPTIONS["max_conns"]),
            "--pipeline", str(PEER_OPTIONS["pipeline"]),
            "--max-incoming", str(PEER_OPTIONS["max_incoming"]),
            "--request-timeout", str(PEER_OPTIONS["request_timeout"]),
            "--rng-seed", str(rng_seed)]


def seed_argv(python, manifest, data_file, log, rng_seed, extra=()):
    # type: (str, str, str, str, int, Sequence[str]) -> List[str]
    return (peer_base_argv(python, manifest, log, SEED[0], rng_seed)
            + ["--seed", "--file", data_file] + list(extra))


def leecher_argv(python, manifest, data_dir, log, name, rng_seed, linger=LEECHER_LINGER,
                 extra=()):
    # type: (str, str, str, str, str, int, float, Sequence[str]) -> List[str]
    return (peer_base_argv(python, manifest, log, name, rng_seed)
            + ["--data-dir", data_dir, "--linger", str(linger)] + list(extra))


def cs_server_argv(python, data_file, log):
    # type: (str, str, str) -> List[str]
    return [python, "-m", "baseline.cs_server", "--host", "0.0.0.0", "--port", str(CS_PORT),
            "--file", data_file, "--log", log, "--name", SEED[0]]


def cs_client_argv(python, manifest, data_file_name, out, log, name):
    # type: (str, str, str, str, str, str) -> List[str]
    url = "http://%s:%d/%s" % (SEED[1], CS_PORT, data_file_name)
    return [python, "-m", "baseline.cs_client", "--url", url, "--manifest", manifest,
            "--out", out, "--log", log, "--name", name]


def tcpdump_argv(pcap):
    # type: (str) -> List[str]
    # -Z root: Ubuntu's tcpdump otherwise drops to user "tcpdump" and may not be
    # allowed to write into the root-owned staging dir.
    return ["tcpdump", "-i", TRANSIT_IFACE, "-s", str(TCPDUMP_SNAPLEN), "-n",
            "-B", str(TCPDUMP_BUFFER_KIB), "-Z", "root", "-w", pcap]


def parse_counters(text):
    # type: (str) -> Dict[str, int]
    """{"tx", "rx"} from `cat tx_bytes rx_bytes` output (two integers)."""
    values = text.split()
    if len(values) != 2 or not all(v.isdigit() for v in values):
        raise ValueError("unexpected counter output %r" % text)
    return {"tx": int(values[0]), "rx": int(values[1])}


def parse_tcpdump_stats(text):
    # type: (str) -> Dict[str, Optional[int]]
    """packets captured / received by filter / dropped by kernel from tcpdump's stderr."""
    stats = {"captured": None, "received_by_filter": None, "dropped_by_kernel": None}
    keys = (("packets captured", "captured"), ("packets received by filter",
                                                "received_by_filter"),
            ("packets dropped by kernel", "dropped_by_kernel"))
    for line in text.splitlines():
        for phrase, key in keys:
            if line.strip().endswith(phrase):
                head = line.strip().split()[0]
                if head.isdigit():
                    stats[key] = int(head)
    return stats


def dist_time(start_ts, complete_ts):
    # type: (Dict[str, float], Dict[str, float]) -> Optional[float]
    """max(complete ts) - min(start ts), None unless every started leecher completed."""
    if not start_ts or set(complete_ts) != set(start_ts):
        return None
    return max(complete_ts.values()) - min(start_ts.values())


def meta_status(path):
    # type: (str) -> Optional[str]
    """status field of a meta.json, None if absent or unreadable."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            meta = json.load(fh)
    except (IOError, OSError, ValueError):
        return None
    return meta.get("status") if isinstance(meta, dict) else None


def child_env(environ):
    # type: (Dict[str, str]) -> Dict[str, str]
    """Environment for child processes: no proxy variables (they would reroute HTTP)."""
    env = {k: v for k, v in environ.items() if k.lower() not in _PROXY_VARS}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


def ensure_private_dir(path):
    # type: (str) -> None
    """Create ``path`` (mode 0755) or check that the existing one is safe to use as root.

    These directories live under the world-writable /tmp and root processes
    write into them, so ValueError unless ``path`` and its parent are real
    directories (not symlinks), ``path`` is not group/world writable and, when
    running as root, is owned by root. Otherwise another local user could
    pre-create /tmp/p2p (or a link) and steer root's writes or deletions.
    """
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.islink(parent) or not os.path.isdir(parent):
        raise ValueError("parent of %s is not a real directory" % path)
    if not os.path.lexists(path):
        os.mkdir(path, 0o755)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("%s is a symlink or not a directory; refusing to use it" % path)
    if st.st_mode & 0o022:
        raise ValueError("%s is group/world writable; refusing to use it" % path)
    if os.geteuid() == 0 and st.st_uid != 0:
        raise ValueError("%s is not owned by root; refusing to use it" % path)


def clear_dir(path):
    # type: (str) -> None
    """Create ``path`` if needed and remove everything inside it, never following symlinks.

    ``path`` must pass ensure_private_dir (so a link planted at e.g. /tmp/p2p
    cannot redirect the deletion elsewhere); entries inside it that are
    symlinks are unlinked, not followed.
    """
    ensure_private_dir(path)
    for entry in os.listdir(path):
        full = os.path.join(path, entry)
        if os.path.isdir(full) and not os.path.islink(full):
            shutil.rmtree(full)
        else:
            os.unlink(full)


def chown_tree(top, path, uid, gid):
    # type: (str, str, int, int) -> int
    """lchown ``path`` recursively plus every directory between it and ``top``.

    ``path`` must be ``top`` or inside it; nothing outside ``top`` is touched and
    symlinks are neither followed nor descended into. Returns the entry count.
    """
    top = os.path.abspath(top)
    path = os.path.abspath(path)
    if os.path.commonpath([top, path]) != top:
        raise ValueError("%s is not inside %s" % (path, top))
    count = 0
    if os.path.isdir(path) and not os.path.islink(path):
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                os.chown(os.path.join(root, name), uid, gid, follow_symlinks=False)
                count += 1
    os.chown(path, uid, gid, follow_symlinks=False)
    count += 1
    cur = os.path.dirname(path)
    while os.path.commonpath([top, cur]) == top and cur != path:
        os.chown(cur, uid, gid, follow_symlinks=False)
        count += 1
        if cur == top:
            break
        cur = os.path.dirname(cur)
    return count


def sha256_file(path):
    # type: (str) -> str
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write_json_atomic(path, obj):
    # type: (str, object) -> None
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def base_meta(cond, mode, run, rng_seed, manifest):
    # type: (dict, str, int, int, dict) -> dict
    """meta.json fields known before the run starts (CONTRACT.md layout plus extras)."""
    n = cond["n"]
    return {
        "exp": cond["exp"], "cond_id": cond["cond_id"], "mode": mode, "run": int(run),
        "n": n, "delay_ms": cond["delay_ms"], "loss_pct": cond["loss_pct"],
        "x_value": cond["x_value"], "x_label": cond["x_label"], "rng_seed": rng_seed,
        "file_size": manifest["size"], "piece_size": manifest["piece_size"],
        "file_sha256": manifest["file_sha256"], "info_hash": manifest["info_hash"],
        "start_time": None, "end_time": None, "status": "error", "error": None,
        "leechers": {name: LEECHERS[name][0] for name in active_leechers(n)},
        "seed_ip": SEED[1],
        "transit_bytes_before": None, "transit_bytes_after": None,
        "transit_iface": TRANSIT_IFACE, "transit_rate_mbps": TRANSIT_MBPS,
        "u_s_mbps": UPLOAD_MBPS["seed"], "u_i_mbps": UPLOAD_MBPS["leecher"],
        "d_min_mbps": DOWNLOAD_MBPS,
        "harness_version": HARNESS_VERSION, "python_version": platform.python_version(),
        "kernel": platform.release(), "cpu_count": os.cpu_count(),
        "leecher_linger": LEECHER_LINGER,
        "leecher_linger_note": ("p2p leechers run with --linger 0: each keeps seeding after "
                                "it completes until the run ends (BitTorrent behaviour; "
                                "the textbook bound assumes every peer uploads throughout)"),
        "peer_options": dict(PEER_OPTIONS), "timeout_s": None,
        "load_avg_start": None, "load_avg_end": None, "launch_spread_s": None,
        "n_complete": 0, "n_ok": 0, "dist_time_s": None, "outputs_sha_ok": {},
        "tcpdump": None, "errors": [],
    }


# ---------------------------------------------------------------------------
# live parts (need root and Mininet)

class Proc(object):
    """A process the harness started inside a Mininet node."""

    def __init__(self, name, popen, out_path, fh):
        self.name = name
        self.popen = popen
        self.out_path = out_path
        self._fh = fh

    def alive(self):
        return self.popen.poll() is None

    def tail(self, limit=600):
        # type: (int) -> str
        try:
            with open(self.out_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - limit))
                return fh.read().decode("utf-8", "replace").strip()
        except (IOError, OSError):
            return ""

    def close_output(self):
        if not self._fh.closed:
            self._fh.close()


def start_proc(node, name, argv, work, env):
    # type: (object, str, List[str], str, Dict[str, str]) -> Proc
    """node.popen(argv) with list args (no shell), stdout+stderr to <work>/<name>.out."""
    out_path = os.path.join(work, "%s.out" % name)
    fh = open(out_path, "wb")
    popen = node.popen(argv, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                       cwd=REPO, env=env)
    return Proc(name, popen, out_path, fh)


def stop_procs(procs, sig=signal.SIGTERM, grace=TERM_GRACE_S):
    # type: (Sequence[Proc], int, float) -> List[str]
    """Signal every live process, wait up to ``grace`` s, SIGKILL leftovers.

    Only the given Popen objects (processes this harness started) are touched.
    Returns the names that had to be killed.
    """
    for p in procs:
        if p.alive():
            try:
                p.popen.send_signal(sig)
            except OSError:
                pass
    deadline = time.time() + grace
    killed = []
    for p in procs:
        remaining = max(0.0, deadline - time.time())
        try:
            p.popen.wait(remaining)
        except subprocess.TimeoutExpired:
            killed.append(p.name)
            p.popen.kill()
            p.popen.wait(10)
    for p in procs:
        p.close_output()
    return killed


def mn_cleanup():
    # type: () -> None
    subprocess.run(["mn", "-c"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=180, check=False)


def wait_listening(node, port, proc, timeout_s=LISTEN_TIMEOUT_S):
    # type: (object, int, Proc, float) -> float
    """Block until something in ``node`` listens on TCP ``port``; seconds waited."""
    from topo.netconf import run_checked
    t0 = time.time()
    while True:
        if run_checked(node, ["ss", "-Hltn", "sport = :%d" % port]).strip():
            return time.time() - t0
        if not proc.alive():
            raise RuntimeError("%s exited with code %s before listening on %d: %s"
                               % (proc.name, proc.popen.returncode, port, proc.tail()))
        if time.time() - t0 > timeout_s:
            raise RuntimeError("%s not listening on %d after %.0f s" % (proc.name, port, timeout_s))
        time.sleep(0.1)


def read_counters(r1):
    # type: (object) -> Dict[str, int]
    from topo.netconf import run_checked
    return parse_counters(run_checked(r1, ["cat"] + list(COUNTER_PATHS)))


def qdisc_dump(net):
    # type: (object) -> str
    from topo import impair
    from topo.netconf import TRANSIT_IFACES
    texts = impair.qdisc_text(net)
    return "".join("=== %s %s: tc -s qdisc show dev %s (time.time()=%.3f) ===\n%s\n"
                   % (node, iface, iface, time.time(), texts[iface].rstrip())
                   for node, iface in TRANSIT_IFACES)


def start_tcpdump(r1, work, env):
    # type: (object, str, Dict[str, str]) -> Proc
    proc = start_proc(r1, "tcpdump", tcpdump_argv(os.path.join(work, "transit.pcap")),
                      work, env)
    deadline = time.time() + TCPDUMP_READY_S
    while time.time() < deadline:
        if "listening on" in proc.tail(2000):
            return proc
        if not proc.alive():
            raise RuntimeError("tcpdump exited with code %s: %s"
                               % (proc.popen.returncode, proc.tail()))
        time.sleep(0.05)
    raise RuntimeError("tcpdump did not report 'listening on' within %.0f s" % TCPDUMP_READY_S)


def stop_tcpdump(proc):
    # type: (Proc) -> Dict[str, Optional[int]]
    """SIGINT and wait, so tcpdump flushes and closes the pcap; returns its counters."""
    if proc.alive():
        proc.popen.send_signal(signal.SIGINT)
    try:
        proc.popen.wait(20)
    except subprocess.TimeoutExpired:
        proc.popen.kill()
        proc.popen.wait(10)
    proc.close_output()
    stats = parse_tcpdump_stats(proc.tail(2000))
    stats["exit_code"] = proc.popen.returncode
    return stats


def wait_for_leechers(leechers, infra, logs, timeout_s, t_launch):
    # type: (Dict[str, Proc], Sequence[Proc], Dict[str, str], float, float) -> dict
    """Poll the leecher logs until all complete, a deadline, or a process dies.

    Returns {"status", "error", "start_ts", "complete"}. Only leechers that have
    not completed are polled, and each poll reads only newly appended bytes.
    """
    tails = {name: LogTail(path) for name, path in logs.items()}
    start_ts = {}  # type: Dict[str, float]
    complete = {}  # type: Dict[str, dict]
    pending = set(leechers)
    deadline = t_launch + timeout_s
    status, error = None, None
    try:
        while status is None:
            dead = []
            for name in sorted(pending):
                exited = not leechers[name].alive()  # check before draining the log
                for ev in tails[name].poll():
                    kind = ev.get("event")
                    if kind == "start" and isinstance(ev.get("ts"), (int, float)):
                        start_ts.setdefault(name, float(ev["ts"]))
                    elif kind == "complete":
                        complete[name] = ev
                if name in complete:
                    pending.discard(name)
                elif exited:
                    dead.append(name)
            if not pending:
                status = "ok"
                break
            if dead:
                status = "error"
                error = "; ".join("%s exited with code %s before completing: %s"
                                  % (n, leechers[n].popen.returncode, leechers[n].tail(300))
                                  for n in dead)
                break
            gone = [p for p in infra if not p.alive()]
            if gone:
                status = "error"
                error = "; ".join("%s exited with code %s mid-run: %s"
                                  % (p.name, p.popen.returncode, p.tail(300)) for p in gone)
                break
            if time.time() > deadline:
                status = "timeout"
                error = "%d of %d leechers had not completed after %.0f s: %s" % (
                    len(pending), len(leechers), timeout_s, ",".join(sorted(pending)))
                break
            time.sleep(POLL_S)
    finally:
        for t in tails.values():
            t.close()
    return {"status": status, "error": error, "start_ts": start_ts, "complete": complete}


def run_one(cond, mode, run, out, timeout_s, manifest, owner, verbose=True):
    # type: (dict, str, int, str, float, dict, Tuple[int, int], bool) -> dict
    """Execute one run end to end; always returns the meta dict that was written."""
    from mininet.log import setLogLevel
    from topo import impair
    from topo.topo import build_net

    setLogLevel("warning")
    exp, cond_id, n = cond["exp"], cond["cond_id"], cond["n"]
    rng_seed = rng_seed_for(exp, cond_id, mode, run)
    random.seed(rng_seed)
    meta = base_meta(cond, mode, run, rng_seed, manifest)
    meta["timeout_s"] = timeout_s
    run_dir = os.path.join(out, run_rel_dir(exp, cond_id, mode, run))
    work = os.path.join(WORK_ROOT, "%s_%s_%s_run%d" % (exp, cond_id, mode, run))
    env = child_env(dict(os.environ))
    py = sys.executable
    names = active_leechers(n)
    infra = []        # type: List[Proc]
    leechers = {}     # type: Dict[str, Proc]
    tcpdump = None    # type: Optional[Proc]
    net = None
    errors = meta["errors"]
    t_begin = time.time()

    def note(msg):
        errors.append(msg)
        if verbose:
            print("    ! %s" % msg)

    try:
        mn_cleanup()
        clear_dir(DATA_ROOT)
        ensure_private_dir(WORK_ROOT)
        clear_dir(work)
        meta["load_avg_start"] = list(os.getloadavg())
        net = build_net(n, mode)
        impair.apply_transit(net, cond["delay_ms"], cond["loss_pct"])
        with open(os.path.join(work, "qdisc_before.txt"), "w") as fh:
            fh.write(qdisc_dump(net))
        r1 = net["r1"]
        meta["transit_bytes_before"] = read_counters(r1)
        tcpdump = start_tcpdump(r1, work, env)

        meta["start_time"] = time.time()
        if mode == "p2p":
            tracker = start_proc(net[TRACKER[0]], "tracker",
                                 tracker_argv(py, os.path.join(work, "tracker.jsonl"), rng_seed),
                                 work, env)
            infra.append(tracker)
            wait_listening(net[TRACKER[0]], TRACKER_PORT, tracker)
            seed = start_proc(net[SEED[0]], "seed",
                              seed_argv(py, MANIFEST_FILE, DATA_FILE,
                                        os.path.join(work, "seed.jsonl"), rng_seed),
                              work, env)
            infra.append(seed)
            wait_listening(net[SEED[0]], PEER_PORT, seed)
        else:
            server = start_proc(net[SEED[0]], "seed",
                                cs_server_argv(py, DATA_FILE, os.path.join(work, "seed.jsonl")),
                                work, env)
            infra.append(server)
            wait_listening(net[SEED[0]], CS_PORT, server)

        logs = {name: os.path.join(work, "%s.jsonl" % name) for name in names}
        t_launch = time.time()
        launch_ts = []
        for name in names:
            data_dir = os.path.join(DATA_ROOT, name)
            if mode == "p2p":
                argv = leecher_argv(py, MANIFEST_FILE, data_dir, logs[name], name, rng_seed)
            else:
                argv = cs_client_argv(py, MANIFEST_FILE, manifest["name"],
                                      os.path.join(data_dir, manifest["name"]), logs[name], name)
            leechers[name] = start_proc(net[name], name, argv, work, env)
            launch_ts.append(time.time())
        meta["launch_spread_s"] = round(launch_ts[-1] - t_launch, 4)
        if meta["launch_spread_s"] > 1.0:
            note("leecher launch spread %.2f s exceeds 1 s" % meta["launch_spread_s"])

        result = wait_for_leechers(leechers, infra, logs, timeout_s, t_launch)
        meta["end_time"] = time.time()
        meta["transit_bytes_after"] = read_counters(r1)
        meta["tcpdump"] = stop_tcpdump(tcpdump)
        tcpdump = None
        meta["status"] = result["status"]
        meta["error"] = result["error"]
        meta["n_complete"] = len(result["complete"])
        meta["n_ok"] = sum(1 for ev in result["complete"].values() if ev.get("ok") is True)
        dt = dist_time(result["start_ts"],
                       {k: float(v["ts"]) for k, v in result["complete"].items()})
        meta["dist_time_s"] = round(dt, 3) if dt is not None else None
        drops = meta["tcpdump"].get("dropped_by_kernel")
        if drops:
            note("tcpdump: %d packets dropped by kernel" % drops)
    except KeyboardInterrupt:
        meta["status"] = "error"
        meta["error"] = "interrupted"
        raise
    except Exception as exc:
        meta["status"] = "error"
        meta["error"] = "%s: %s" % (type(exc).__name__, exc)
        errors.append(traceback.format_exc(limit=6))
        if verbose:
            print("    ! %s" % meta["error"])
    finally:
        if meta["end_time"] is None:
            meta["end_time"] = time.time()
        if tcpdump is not None:
            try:
                meta["tcpdump"] = stop_tcpdump(tcpdump)
            except Exception as exc:
                note("stopping tcpdump: %r" % exc)
        # Peers first, while the tracker can still take their `stopped`
        # announce; then the tracker / server.
        trackers = [p for p in infra if p.name == "tracker"]
        killed = stop_procs(list(leechers.values()) + [p for p in infra if p not in trackers])
        killed += stop_procs(trackers)
        if killed:
            note("SIGKILL needed after %.0f s for: %s" % (TERM_GRACE_S, ",".join(killed)))
        if net is not None:
            try:
                with open(os.path.join(work, "qdisc_after.txt"), "w") as fh:
                    fh.write(qdisc_dump(net))
            except Exception as exc:
                note("qdisc_after: %r" % exc)
            try:
                net.stop()
            except Exception as exc:
                note("net.stop: %r" % exc)
        meta["load_avg_end"] = list(os.getloadavg())
        for name in names:
            path = os.path.join(DATA_ROOT, name, manifest["name"])
            if os.path.isfile(path) and not os.path.islink(path):
                meta["outputs_sha_ok"][name] = sha256_file(path) == manifest["file_sha256"]
            else:
                meta["outputs_sha_ok"][name] = False
        meta["harness_elapsed_s"] = round(time.time() - t_begin, 2)
        _publish(work, run_dir, meta, out, owner, note)
        try:
            clear_dir(DATA_ROOT)
        except Exception as exc:
            note("clearing %s: %r" % (DATA_ROOT, exc))
    return meta


def _publish(work, run_dir, meta, out, owner, note):
    """Copy the staged files into run_dir once, write meta.json, chown, drop staging."""
    try:
        if os.path.islink(run_dir):
            raise ValueError("%s is a symlink" % run_dir)
        if os.path.isdir(run_dir):
            shutil.rmtree(run_dir)  # stale files from an earlier attempt of this run
        os.makedirs(run_dir)
        if os.path.isdir(work):
            for entry in sorted(os.listdir(work)):
                src = os.path.join(work, entry)
                if os.path.isfile(src) and not os.path.islink(src):
                    shutil.copyfile(src, os.path.join(run_dir, entry))
    except Exception as exc:
        note("copying run files: %r" % exc)
    write_json_atomic(os.path.join(run_dir, "meta.json"), meta)
    try:
        chown_tree(out, run_dir, owner[0], owner[1])
    except Exception as exc:
        print("    ! chown %s: %r" % (run_dir, exc))
    try:
        shutil.rmtree(work)
    except OSError:
        pass


def stray_processes():
    # type: () -> List[str]
    """Our own components still running (e.g. from a crashed earlier harness); reported, not killed."""
    found = []
    markers = (b"peer.peer", b"tracker.tracker", b"baseline.cs_server", b"baseline.cs_client")
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open("/proc/%s/cmdline" % entry, "rb") as fh:
                argv = fh.read().split(b"\0")
        except (IOError, OSError):
            continue
        if len(argv) > 2 and argv[1] == b"-m" and argv[2] in markers:
            found.append("%s %s" % (entry, b" ".join(argv).decode("utf-8", "replace")[:120]))
    return found


def run_analyze(out, owner):
    # type: (str, Tuple[int, int]) -> int
    """experiments.analyze on ``out`` as the repo owner (not root)."""
    uid, gid = owner

    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    env = child_env(dict(os.environ))
    return subprocess.call([sys.executable, "-m", "experiments.analyze", "--results", out],
                           cwd=REPO, env=env, preexec_fn=drop if os.geteuid() == 0 else None)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sudo python3 -m experiments.run_experiment",
                                     description="P2P vs client-server measurement harness")
    parser.add_argument("--exp", required=True, choices=["E1", "E2", "E3", "all"])
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--out", default="results/")
    parser.add_argument("--cond", default=None, help="only this condition id (e.g. N16)")
    parser.add_argument("--mode", default=None, choices=MODES, help="only this mode")
    parser.add_argument("--resume", action="store_true",
                        help="skip runs whose meta.json status is already ok")
    parser.add_argument("--timeout", type=float, default=900.0,
                        help="seconds from leecher launch until a run is marked timeout")
    parser.add_argument("--analyze", action="store_true",
                        help="run experiments.analyze on --out at the end")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        print("run_experiment must run as root (Mininet)", file=sys.stderr)
        return 2
    if args.runs < 1 or args.timeout <= 0:
        parser.error("--runs must be >= 1 and --timeout > 0")
    try:
        conds = select_conditions(args.exp, args.cond)
    except ValueError as exc:
        parser.error(str(exc))
    modes = [args.mode] if args.mode else list(MODES)
    os.chdir(REPO)
    sys.stdout.reconfigure(line_buffering=True)

    from common.manifest import load_manifest
    manifest = load_manifest(MANIFEST_FILE)
    if not os.path.isfile(DATA_FILE) or os.path.getsize(DATA_FILE) != manifest["size"]:
        print("data file %s missing or wrong size" % DATA_FILE, file=sys.stderr)
        return 2
    out = os.path.abspath(args.out)
    st = os.stat(REPO)
    owner = (st.st_uid, st.st_gid)
    os.makedirs(out, exist_ok=True)

    strays = stray_processes()
    if strays:
        print("WARNING: components from an earlier run are still alive (not killed):\n  "
              + "\n  ".join(strays))

    plan = plan_runs(conds, modes, args.runs)
    print("harness %s: %d runs -> %s (timeout %.0f s, load avg %s, %d CPUs)"
          % (HARNESS_VERSION, len(plan), out, args.timeout,
             " ".join("%.2f" % x for x in os.getloadavg()), os.cpu_count()))
    counts = {"ok": 0, "timeout": 0, "error": 0, "skipped": 0}
    t0 = time.time()
    try:
        for i, (cond, mode, run) in enumerate(plan, 1):
            label = "%s/%s/%s/run%d" % (cond["exp"], cond["cond_id"], mode, run)
            meta_path = os.path.join(out, run_rel_dir(cond["exp"], cond["cond_id"], mode, run),
                                     "meta.json")
            if args.resume and meta_status(meta_path) == "ok":
                counts["skipped"] += 1
                print("[%d/%d] %-22s skipped (already ok)" % (i, len(plan), label))
                continue
            t_run = time.time()
            meta = run_one(cond, mode, run, out, args.timeout, manifest, owner)
            counts[meta["status"]] = counts.get(meta["status"], 0) + 1
            dt = meta.get("dist_time_s")
            print("[%d/%d] %-22s %-7s dist %s  ok %d/%d  load %.1f  elapsed %.1f s%s"
                  % (i, len(plan), label, meta["status"],
                     "%7.1f s" % dt if dt is not None else "      -  ",
                     meta["n_ok"], meta["n"], (meta["load_avg_start"] or [0.0])[0],
                     time.time() - t_run,
                     "  (%s)" % meta["error"][:160] if meta.get("error") else ""))
    finally:
        try:
            chown_tree(out, out, owner[0], owner[1])
        except Exception as exc:
            print("chown %s: %r" % (out, exc))
        print("done in %.1f s: %s" % (time.time() - t0,
                                      ", ".join("%s %d" % kv for kv in sorted(counts.items()))))
    if args.analyze:
        return run_analyze(out, owner)
    return 0 if counts["error"] == 0 and counts["timeout"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
