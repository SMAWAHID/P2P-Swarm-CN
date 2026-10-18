"""Packet-capture evidence (spec Section 11.2). Run as root from the repo root;
``evidence/capture_demo.sh`` is the entry point.

One N = 8 p2p swarm on the E2 ``loss5`` transit condition (10 ms each way,
5 % loss both directions, rate 100mbit) is captured three ways at once:

* ``announce.pcapng``: tracker host, ``tcp port 8000``, full snaplen, from
  before the seed starts until shortly after every leecher's ``started``
  announce (HTTP GET /announce and the JSON replies);
* ``peerwire.pcapng``: leecher p1, ``tcp port 6881`` to or from LANs A and B
  (so the lossy transit does not muddy it), full snaplen, first
  ``--peerwire-packets`` packets: HANDSHAKE, BITFIELD, REQUEST, PIECE, HAVE;
* ``transit_loss5.pcapng``: r1-eth2, snaplen 96, the first ``--window``
  seconds of the swarm (TCP retransmissions caused by the netem loss).

tcpdump writes pcap files to a local staging directory; ``editcap -F pcapng``
converts them into ``--outdir``. tshark then writes text summaries next to
them, run as the owner of the repository (tshark refuses Lua plugins as root),
and the script checks that each capture shows what it must:
announce has a GET /announce and a 200 JSON reply with "peers"; peerwire
has all five message types and at least one full 262144-byte PIECE;
transit_loss5 has at least one ``tcp.analysis.retransmission``.
Exit status 0 only if all checks pass.
"""
import argparse
import collections
import os
import pwd
import shutil
import subprocess
import sys
import time
from typing import Dict, List, Tuple

from common.addressing import (PEER_PORT, SEED, TRACKER, TRACKER_PORT,
                               active_leechers)
from experiments import run_experiment as rx
from experiments.conditions import get_condition, rng_seed_for

LUA = os.path.join(rx.REPO, "evidence", "p2pcn.lua")
STAGE = "/tmp/p2p-capture"
PEERWIRE_HOST = "p1"


def tshark_as(owner, argv, timeout=600):
    # type: (Tuple[int, int], List[str], float) -> str
    """Run tshark (argv without the program name) as the repo owner; stdout text."""
    uid, gid = owner
    env = rx.child_env(dict(os.environ))
    try:
        env["HOME"] = pwd.getpwuid(uid).pw_dir
    except KeyError:
        env["HOME"] = "/tmp"

    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    proc = subprocess.run(["tshark"] + argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, env=env, cwd=rx.REPO, timeout=timeout,
                          preexec_fn=drop if os.geteuid() == 0 else None)
    if proc.returncode != 0:
        raise RuntimeError("tshark %s exited %d: %s" % (" ".join(argv), proc.returncode,
                                                        proc.stderr.strip()[:500]))
    return proc.stdout


def capture(args, owner):
    # type: (argparse.Namespace, Tuple[int, int]) -> Dict[str, str]
    """Run the swarm with the three captures; returns {name: staged pcap path}."""
    from mininet.log import setLogLevel
    from common.manifest import load_manifest
    from topo import impair
    from topo.topo import build_net

    setLogLevel("warning")
    cond = get_condition("E2", "loss5")
    manifest = load_manifest(rx.MANIFEST_FILE)
    rng_seed = rng_seed_for("CAP", "loss5", "p2p", 1)
    env = rx.child_env(dict(os.environ))
    py = sys.executable
    rx.mn_cleanup()
    rx.clear_dir(rx.DATA_ROOT)
    rx.clear_dir(STAGE)
    pcaps = {k: os.path.join(STAGE, k + ".pcap")
             for k in ("announce", "peerwire", "transit_loss5")}
    procs = []  # type: List[rx.Proc]
    dumps = {}  # type: Dict[str, rx.Proc]
    net = build_net(cond["n"], "p2p")
    try:
        impair.apply_transit(net, cond["delay_ms"], cond["loss_pct"])
        impair.show_qdiscs(net)
        tracker_if = net[TRACKER[0]].defaultIntf().name
        p1_if = net[PEERWIRE_HOST].defaultIntf().name
        argvs = {
            "announce": ["tcpdump", "-i", tracker_if, "-s", "0", "-n", "-Z", "root",
                         "-w", pcaps["announce"], "tcp", "port", str(TRACKER_PORT)],
            "peerwire": ["tcpdump", "-i", p1_if, "-s", "0", "-n", "-Z", "root",
                         "-c", str(args.peerwire_packets), "-w", pcaps["peerwire"],
                         "tcp", "port", str(PEER_PORT), "and", "not", "net", "10.0.3.0/24"],
            "transit_loss5": rx.tcpdump_argv(pcaps["transit_loss5"]),
        }
        nodes = {"announce": TRACKER[0], "peerwire": PEERWIRE_HOST, "transit_loss5": "r1"}
        for key in ("announce", "peerwire", "transit_loss5"):
            proc = rx.start_proc(net[nodes[key]], "tcpdump_" + key, argvs[key], STAGE, env)
            dumps[key] = proc
            deadline = time.time() + rx.TCPDUMP_READY_S
            while "listening on" not in proc.tail(2000):
                if not proc.alive() or time.time() > deadline:
                    raise RuntimeError("tcpdump %s failed: %s" % (key, proc.tail()))
                time.sleep(0.05)
        print("*** captures running: %s" % ", ".join(sorted(pcaps.values())))

        tracker = rx.start_proc(net[TRACKER[0]], "tracker",
                                rx.tracker_argv(py, os.path.join(STAGE, "tracker.jsonl"),
                                                rng_seed), STAGE, env)
        procs.append(tracker)
        rx.wait_listening(net[TRACKER[0]], TRACKER_PORT, tracker)
        seed = rx.start_proc(net[SEED[0]], "seed",
                             rx.seed_argv(py, rx.MANIFEST_FILE, rx.DATA_FILE,
                                          os.path.join(STAGE, "seed.jsonl"), rng_seed),
                             STAGE, env)
        procs.append(seed)
        rx.wait_listening(net[SEED[0]], PEER_PORT, seed)
        t0 = time.time()
        for name in active_leechers(cond["n"]):
            procs.append(rx.start_proc(
                net[name], name,
                rx.leecher_argv(py, rx.MANIFEST_FILE, os.path.join(rx.DATA_ROOT, name),
                                os.path.join(STAGE, name + ".jsonl"), name, rng_seed),
                STAGE, env))
        print("*** tracker, seed and %d leechers started; transit loss %s%%, delay %s ms "
              "each way" % (cond["n"], cond["loss_pct"], cond["delay_ms"]))

        stopped = set()
        while time.time() - t0 < args.window:
            elapsed = time.time() - t0
            if "announce" not in stopped and elapsed >= args.announce_seconds:
                print("*** announce capture stopped after %.0f s: %s"
                      % (elapsed, rx.stop_tcpdump(dumps["announce"])))
                stopped.add("announce")
            if "peerwire" not in stopped and not dumps["peerwire"].alive():
                print("*** peerwire capture reached %d packets after %.0f s: %s"
                      % (args.peerwire_packets, elapsed, rx.stop_tcpdump(dumps["peerwire"])))
                stopped.add("peerwire")
            gone = [p.name for p in procs if not p.alive()]
            if gone:
                raise RuntimeError("process(es) exited during capture: %s" % gone)
            time.sleep(0.5)
        for key in ("announce", "peerwire", "transit_loss5"):
            if key not in stopped:
                print("*** %s capture stopped at %.0f s: %s"
                      % (key, time.time() - t0, rx.stop_tcpdump(dumps[key])))
                stopped.add(key)
        done = 0
        for name in active_leechers(cond["n"]):
            tail = rx.LogTail(os.path.join(STAGE, name + ".jsonl"))
            events = tail.poll()
            tail.close()
            pieces = sum(1 for e in events if e.get("event") == "piece_recv")
            done += any(e.get("event") == "complete" for e in events)
            print("    %-4s pieces held %3d/%d" % (name, pieces, manifest["num_pieces"]))
        print("*** %d of %d leechers complete when the %d s window closed (the swarm is "
              "stopped here; only the captures were needed)" % (done, cond["n"], args.window))
    finally:
        for proc in dumps.values():
            if proc.alive():
                rx.stop_tcpdump(proc)
        rx.stop_procs([p for p in procs if p.name != "tracker"])
        rx.stop_procs([p for p in procs if p.name == "tracker"])
        net.stop()
        rx.clear_dir(rx.DATA_ROOT)
    return pcaps


def convert(pcaps, outdir, owner):
    # type: (Dict[str, str], str, Tuple[int, int]) -> Dict[str, str]
    out = {}
    for key, src in sorted(pcaps.items()):
        dst = os.path.join(outdir, key + ".pcapng")
        subprocess.run(["editcap", "-F", "pcapng", src, dst], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        os.chown(dst, owner[0], owner[1], follow_symlinks=False)
        out[key] = dst
        print("*** %s -> %s (%d bytes)" % (src, dst, os.path.getsize(dst)))
    return out


def _count_lines(text):
    return sum(1 for line in text.splitlines() if line.strip())


def summarize_and_check(files, outdir, owner):
    # type: (Dict[str, str], str, Tuple[int, int]) -> List[str]
    """Write pcaps/*.txt with tshark (as the repo owner) and return failed checks."""
    failures = []
    texts = {}

    # announce: HTTP summary plus the request URIs and JSON bodies.
    ann = files["announce"]
    summary = tshark_as(owner, ["-r", ann, "-Y", "http"])
    detail = tshark_as(owner, ["-r", ann, "-Y", "http", "-T", "fields", "-E", "separator=|",
                               "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
                               "-e", "http.request.uri", "-e", "http.response.code",
                               "-e", "http.file_data"])
    detail = "\n".join(_decode_body(line) for line in detail.splitlines())
    n_get = _count_lines(tshark_as(owner, ["-r", ann, "-Y",
                                           'http.request.uri contains "/announce?"']))
    n_ok = _count_lines(tshark_as(owner, ["-r", ann, "-Y",
                                          'http.response.code == 200 && '
                                          'http.file_data contains "peers"']))
    texts["announce"] = ("# tshark -r pcaps/announce.pcapng -Y http\n%s\n"
                         "# fields: frame|src|dst|uri|status|body\n%s\n"
                         "# check: %d GET /announce requests, %d HTTP 200 replies carrying "
                         "\"peers\"\n" % (summary.rstrip(), detail.rstrip(), n_get, n_ok))
    if n_get < 1 or n_ok < 1:
        failures.append("announce.pcapng: %d GET /announce, %d 200 replies with peers"
                        % (n_get, n_ok))

    # peerwire: the Lua dissector, plus message counts per type.
    pw = files["peerwire"]
    lua = ["-X", "lua_script:%s" % LUA, "-r", pw, "-Y", "p2pcn"]
    summary = tshark_as(owner, lua)
    fields = tshark_as(owner, lua + ["-T", "fields", "-e", "p2pcn.type",
                                     "-e", "p2pcn.piece_len"])
    names = {0: "HANDSHAKE", 1: "BITFIELD", 2: "REQUEST", 3: "PIECE", 4: "HAVE"}
    counts = collections.Counter()
    full_pieces = 0
    for line in fields.splitlines():
        parts = line.split("\t")
        for t in parts[0].split(","):
            if t.strip().isdigit():
                counts[names.get(int(t), "type%s" % t)] += 1
        if len(parts) > 1:
            full_pieces += sum(1 for v in parts[1].split(",") if v.strip() == "262144")
    texts["peerwire"] = ("# tshark -X lua_script:evidence/p2pcn.lua -r pcaps/peerwire.pcapng "
                         "-Y p2pcn\n%s\n# messages by type: %s\n# full 262144-byte PIECE "
                         "messages: %d\n" % (summary.rstrip(), dict(sorted(counts.items())),
                                             full_pieces))
    missing = [n for n in names.values() if counts[n] == 0]
    if missing or full_pieces < 1:
        failures.append("peerwire.pcapng: missing %s, full PIECEs %d" % (missing, full_pieces))

    # transit: retransmission count and share.
    tr = files["transit_loss5"]
    lens = tshark_as(owner, ["-r", tr, "-Y", "tcp", "-T", "fields", "-e", "tcp.len",
                             "-e", "tcp.analysis.retransmission"])
    total_pkts = retrans_pkts = total_bytes = retrans_bytes = 0
    for line in lens.splitlines():
        parts = line.split("\t")
        if not parts[0].strip().isdigit():
            continue
        size = int(parts[0])
        total_pkts += 1
        total_bytes += size
        if len(parts) > 1 and parts[1].strip():
            retrans_pkts += 1
            retrans_bytes += size
    first = tshark_as(owner, ["-r", tr, "-Y", "tcp.analysis.retransmission", "-c", "20000"])
    first = "\n".join(first.splitlines()[:30])
    pct = 100.0 * retrans_bytes / total_bytes if total_bytes else 0.0
    texts["transit_loss5"] = (
        "# tshark -r pcaps/transit_loss5.pcapng -Y tcp.analysis.retransmission\n"
        "# TCP packets %d, retransmissions %d (%.2f%% of packets); TCP payload bytes %d, "
        "retransmitted %d (%.2f%%)\n# first 30 retransmissions:\n%s\n"
        % (total_pkts, retrans_pkts, 100.0 * retrans_pkts / max(total_pkts, 1),
           total_bytes, retrans_bytes, pct, first))
    if retrans_pkts < 1:
        failures.append("transit_loss5.pcapng: no tcp.analysis.retransmission")

    for key, text in texts.items():
        path = os.path.join(outdir, key + ".txt")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.chown(path, owner[0], owner[1], follow_symlinks=False)
        last = [l for l in text.splitlines() if l.startswith("# ")]
        print("*** %s: %s" % (path, " | ".join(last[-2:])))
    return failures


def _decode_body(line):
    # type: (str) -> str
    """tshark prints http.file_data as hex on some versions: show the JSON text."""
    parts = line.split("|")
    body = parts[-1].replace(":", "").strip()
    if len(parts) >= 6 and body and len(body) % 2 == 0:
        try:
            parts[-1] = bytes.fromhex(body).decode("utf-8").strip()
        except ValueError:
            pass
    return "|".join(parts)


def main(argv=None):
    parser = argparse.ArgumentParser(description="pcap evidence for spec 11.2 (root)")
    parser.add_argument("--outdir", default=os.path.join(rx.REPO, "pcaps"))
    parser.add_argument("--window", type=float, default=60.0,
                        help="seconds of transit capture after the leechers start")
    parser.add_argument("--announce-seconds", type=float, default=12.0,
                        help="seconds after leecher start to stop the announce capture")
    parser.add_argument("--peerwire-packets", type=int, default=3000)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("capture_demo must run as root", file=sys.stderr)
        return 2
    os.chdir(rx.REPO)
    sys.stdout.reconfigure(line_buffering=True)
    st = os.stat(rx.REPO)
    owner = (st.st_uid, st.st_gid)
    outdir = os.path.abspath(args.outdir)
    os.makedirs(outdir, exist_ok=True)
    os.chown(outdir, owner[0], owner[1], follow_symlinks=False)
    try:
        pcaps = capture(args, owner)
        files = convert(pcaps, outdir, owner)
        failures = summarize_and_check(files, outdir, owner)
    finally:
        shutil.rmtree(STAGE, ignore_errors=True)
    if failures:
        print("CAPTURE CHECKS FAILED:\n  " + "\n  ".join(failures))
        return 1
    print("CAPTURE CHECKS PASSED: announce, peerwire, transit_loss5 in %s" % outdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
