"""End-to-end swarms on 127.0.0.1 (spec Section 12 step 3).

Real subprocesses: the Flask tracker (announce interval 2 s), one or two seeds
and three leechers on distinct ports. Every case has a hard deadline and all
processes are killed in a finally block, so a hang fails instead of hanging.
"""
import os
import signal
import socket
import subprocess
import sys
import time

import pytest

from common.logutil import read_events
from common.manifest import create_manifest, save_manifest
from peer.peer import make_peer_id

DEADLINE_S = 60.0
RNG_SEED = 5
MIB = 1 << 20


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def events_of(path, event=None):
    if not os.path.exists(path):
        return []
    evs = read_events(path)
    return [e for e in evs if event is None or e["event"] == event]


class Swarm:
    """Starts and tears down the tracker and peers of one test."""

    def __init__(self, tmp_path, repo_root, src, piece_size):
        self.tmp = tmp_path
        self.repo = repo_root
        self.src = src
        self.manifest = create_manifest(src, piece_size=piece_size)
        self.manifest_path = str(tmp_path / "file.manifest.json")
        save_manifest(self.manifest, self.manifest_path)
        self.procs = {}
        self.ports = {}
        self.tracker_url = None

    def log(self, name):
        return str(self.tmp / ("%s.jsonl" % name))

    def output(self, name):
        return str(self.tmp / name / self.manifest["name"])

    def _spawn(self, name, argv):
        out = open(str(self.tmp / ("%s.out" % name)), "wb")
        self.procs[name] = subprocess.Popen([sys.executable] + argv, cwd=self.repo,
                                            stdout=out, stderr=subprocess.STDOUT)
        out.close()

    def _wait_port(self, name, port):
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.procs[name].poll() is not None:
                raise AssertionError("%s exited early: %s" % (name, self.dump(name)))
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise AssertionError("%s never listened on %d" % (name, port))

    def start_tracker(self):
        port = free_port()
        self._spawn("tracker", ["-m", "tracker.tracker", "--host", "127.0.0.1", "--port", str(port),
                                "--log", self.log("tracker"), "--interval", "2", "--expiry", "30"])
        self._wait_port("tracker", port)
        self.tracker_url = "http://127.0.0.1:%d" % port

    def start_peer(self, name, seed=False, extra=(), wait=True):
        port = free_port()
        argv = ["-m", "peer.peer", "--manifest", self.manifest_path, "--tracker", self.tracker_url,
                "--host", "127.0.0.1", "--port", str(port), "--log", self.log(name),
                "--name", name, "--rng-seed", str(RNG_SEED)]
        if seed:
            argv += ["--seed", "--file", self.src]
        else:
            argv += ["--data-dir", str(self.tmp / name)]
        self._spawn(name, argv + list(extra))
        self.ports[name] = port
        if wait:
            self._wait_port(name, port)

    def start_leechers(self, names, extra=()):
        """Launch all leechers at once (as the harness does), then wait for each."""
        for name in names:
            self.start_peer(name, extra=extra, wait=False)
        for name in names:
            self._wait_port(name, self.ports[name])

    def wait_announced(self, name):
        self.wait_for(lambda: any(e.get("status") == 200
                                  for e in events_of(self.log(name), "announce_recv")),
                      "%s announced" % name)

    def wait_for(self, cond, what, deadline_s=DEADLINE_S):
        deadline = time.time() + deadline_s
        while time.time() < deadline:
            if cond():
                return
            time.sleep(0.1)
        raise AssertionError("timed out waiting for %s\n%s" % (
            what, "\n".join(self.dump(n) for n in self.procs)))

    def wait_complete(self, names):
        self.wait_for(lambda: all(events_of(self.log(n), "complete") for n in names),
                      "leechers %s to complete" % (names,))

    def dump(self, name):
        try:
            with open(str(self.tmp / ("%s.out" % name)), "rb") as f:
                text = f.read()[-2000:].decode("utf-8", "replace")
        except OSError:
            text = ""
        return "--- %s (rc=%s) ---\n%s" % (name, self.procs[name].poll(), text)

    def stop(self, name):
        """SIGTERM one process; returns its exit code."""
        proc = self.procs[name]
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        return proc.wait(15)

    def kill_all(self):
        for proc in self.procs.values():
            if proc.poll() is None:
                proc.kill()
        for proc in self.procs.values():
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                pass


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def check_leechers(sw, names):
    """Every leecher logged complete ok=true and its file equals the source."""
    source = read_bytes(sw.src)
    for name in names:
        done = events_of(sw.log(name), "complete")
        assert len(done) == 1 and done[0]["ok"] is True, (name, done)
        assert done[0]["total_bytes"] == len(source)
        assert sum(done[0]["bytes_by_source_ip"].values()) == len(source)
        assert read_bytes(sw.output(name)) == source, name


@pytest.fixture
def swarm_factory(tmp_path, repo_root, make_file):
    made = []

    def _make(size, piece_size=256 * 1024):
        sw = Swarm(tmp_path, repo_root, make_file(size, "source.bin"), piece_size)
        made.append(sw)
        sw.start_tracker()
        return sw

    yield _make
    for sw in made:
        sw.kill_all()


LEECHERS = ["l1", "l2", "l3"]


def test_swarm_distributes_file_and_leechers_trade(swarm_factory):
    """1 seed + 3 leechers, 5 MiB / 20 pieces. The seed accepts one download
    connection at a time, so the leechers it turns away must get pieces from
    each other: proves leecher-to-leecher swarming on a link with no tc."""
    sw = swarm_factory(5 * MIB)
    assert sw.manifest["num_pieces"] == 20
    sw.start_peer("seed", seed=True, extra=["--max-incoming", "1"])
    sw.wait_announced("seed")
    sw.start_leechers(LEECHERS)
    sw.wait_complete(LEECHERS)
    check_leechers(sw, LEECHERS)

    seed_id = make_peer_id(RNG_SEED, "seed").hex()
    from_leechers = [e for n in LEECHERS for e in events_of(sw.log(n), "piece_recv")
                     if e["from_peer"] != seed_id]
    assert from_leechers, "no leecher received a piece from another leecher"
    for name in LEECHERS:
        recv = events_of(sw.log(name), "piece_recv")
        assert sorted(e["index"] for e in recv) == list(range(20))  # each piece logged once
        start = events_of(sw.log(name), "start")[0]
        assert start["role"] == "leecher" and start["rng_seed"] == RNG_SEED
        announced = [e["announce_event"] for e in events_of(sw.log(name), "announce_sent")]
        assert announced[0] == "started" and announced.count("completed") == 1

    # Clean shutdown on SIGTERM: exit 0, announce stopped, exit logged last.
    for name in ["seed"] + LEECHERS:
        assert sw.stop(name) == 0, sw.dump(name)
        evs = events_of(sw.log(name))
        assert evs[-1]["event"] == "exit" and evs[-1]["reason"] == "signal"
        assert any(e["event"] == "announce_sent" and e["announce_event"] == "stopped" for e in evs)


def test_swarm_short_last_piece_default_options(swarm_factory):
    sw = swarm_factory(5 * MIB + 12345)
    assert sw.manifest["num_pieces"] == 21
    sw.start_peer("seed", seed=True)
    sw.wait_announced("seed")
    sw.start_leechers(LEECHERS)
    sw.wait_complete(LEECHERS)
    check_leechers(sw, LEECHERS)
    last = [e for n in LEECHERS for e in events_of(sw.log(n), "piece_recv") if e["index"] == 20]
    assert len(last) == 3 and all(e["bytes"] == 12345 for e in last)


def test_corrupt_peer_is_banned_and_outputs_stay_correct(swarm_factory):
    sw = swarm_factory(5 * MIB)
    sw.start_peer("seed", seed=True)
    sw.start_peer("evil", seed=True, extra=["--corrupt-rate", "1.0"])
    sw.wait_announced("seed")
    sw.wait_announced("evil")
    sw.start_leechers(LEECHERS)
    sw.wait_complete(LEECHERS)
    check_leechers(sw, LEECHERS)

    evil_id = make_peer_id(RNG_SEED, "evil").hex()
    fails = [e for n in LEECHERS for e in events_of(sw.log(n), "hash_fail")]
    bans = [e for n in LEECHERS for e in events_of(sw.log(n), "ban")]
    assert fails and all(e["from_peer"] == evil_id for e in fails)
    assert bans and all(e["peer_id"] == evil_id and e["strikes"] == 3 for e in bans)
    for name in LEECHERS:
        # Nothing from the corrupt peer was ever accepted.
        assert all(e["from_peer"] != evil_id for e in events_of(sw.log(name), "piece_recv"))
    sent = events_of(sw.log("evil"), "piece_sent")
    assert sent and all(e["corrupted"] is True for e in sent)


def test_seed_leaves_after_one_copy_and_leechers_finish(swarm_factory):
    size = 5 * MIB
    sw = swarm_factory(size)
    sw.start_peer("seed", seed=True, extra=["--leave-after-upload-bytes", str(size)])
    sw.wait_announced("seed")
    sw.start_leechers(LEECHERS)
    sw.wait_for(lambda: sw.procs["seed"].poll() is not None, "seed to leave")
    assert sw.procs["seed"].returncode == 0, sw.dump("seed")
    exit_ev = events_of(sw.log("seed"))[-1]
    assert exit_ev["event"] == "exit" and exit_ev["reason"] == "upload_limit"
    assert exit_ev["uploaded"] >= size and exit_ev["pieces_confirmed"] == 20
    assert any(e.get("announce_event") == "stopped" for e in events_of(sw.log("tracker"), "request"))
    sw.wait_complete(LEECHERS)
    check_leechers(sw, LEECHERS)


def test_peer_nobody_can_dial_still_uploads(swarm_factory):
    """Connections carry data both ways and complete peers dial out: l3 accepts
    no incoming connections, yet is the only source l1 and l2 can finish from.

    The seed (one upload slot) announces into an empty swarm, so it dials
    nobody; l3 dials it and takes the whole file; the seed then leaves, since
    every piece is confirmed held elsewhere. Only after that do l1 and l2 start:
    they cannot dial l3, so they finish only because l3, now complete, dials
    them and uploads over connections it opened itself."""
    size = 5 * MIB
    sw = swarm_factory(size)
    sw.start_peer("seed", seed=True, extra=["--max-incoming", "1",
                                            "--leave-after-upload-bytes", str(size)])
    sw.wait_announced("seed")
    sw.start_peer("l3", extra=["--max-incoming", "0"])
    sw.wait_complete(["l3"])
    sw.wait_for(lambda: sw.procs["seed"].poll() is not None, "seed to leave")
    sw.start_leechers(["l1", "l2"])
    sw.wait_complete(LEECHERS)
    check_leechers(sw, LEECHERS)

    l3_id = make_peer_id(RNG_SEED, "l3").hex()
    seed_id = make_peer_id(RNG_SEED, "seed").hex()
    recv = [e for n in ("l1", "l2") for e in events_of(sw.log(n), "piece_recv")]
    assert all(e["from_peer"] != seed_id for e in recv)  # the seed was gone
    assert any(e["from_peer"] == l3_id for e in recv)
    l3_events = events_of(sw.log("l3"))
    assert not [e for e in l3_events if e["event"] == "handshake_ok" and e["direction"] == "in"]
    to_peers = {e["to_peer"] for e in l3_events if e["event"] == "piece_sent"}
    assert to_peers & {make_peer_id(RNG_SEED, n).hex() for n in ("l1", "l2")}
