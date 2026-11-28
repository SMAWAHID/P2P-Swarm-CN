"""Scripted live proof of concept (spec Section 11.4). Run as root from the repo root:

    sudo python3 -m demo.run_demo            # all 8 steps back to back
    sudo python3 -m demo.run_demo --step     # pause (Enter) before every step
    sudo python3 -m demo.run_demo --quick    # tracker expiry 15 s instead of 30 s

1. topology with 8 active leechers (plus the extra hosts the later steps need) and
   routing evidence;
2. create the manifest and show it;
3. start the tracker and the seed, show /debug/state;
4. start 8 leechers across LANs A, B and C, live progress table every 2 s;
5. integrity: a second seed that corrupts 30 % of the pieces it uploads; its
   hash_fail and ban events, and every file still verifies;
6. churn: a seed that leaves after uploading one file's worth of bytes, 2
   leechers killed with SIGKILL mid-run, the tracker expiring them, the rest
   finishing;
7. sha256sum of every output against the original;
8. the client-server baseline with the same 8 leechers, both distribution
   times side by side.

The topology is built with all 16 leecher hosts so that step 5 has a host for
the corrupt peer that is not one of the 8 leechers; only the first 8 hosts in
the round-robin order (p1 p6 p12 p2 p7 p13 p3 p8) ever run a leecher, the
corrupt peer runs on p14 (the 9th in that order) and the other hosts stay idle.
The transit carries the E1 condition (rate 100mbit, no delay, no loss).

Everything printed is also written to results/demo/demo_<timestamp>.log, and
every component's JSON-lines log is copied to results/demo/demo_<timestamp>/
(staged under /tmp/p2p-demo while running, like the harness does).
"""
import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
from typing import Dict, List, Optional, Sequence

from common.addressing import (CS_PORT, LEECHERS, LEECHER_ORDER, PEER_PORT, SEED, TRACKER,
                               TRACKER_PORT, active_leechers, lan_of_ip)
from experiments import run_experiment as rx

N_LEECHERS = 8
CORRUPT_HOST = LEECHER_ORDER[N_LEECHERS]       # p14, the 9th host in round-robin order
CORRUPT_RATE = 0.3
STAGE_ROOT = "/tmp/p2p-demo"
SWARM_TIMEOUT_S = 600.0
TABLE_EVERY_S = 2.0
DEMO_SEED = 20261017
_GET_JSON = ("import sys, urllib.request\n"
             "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
             "print(opener.open(sys.argv[1], timeout=5).read().decode())\n")


class Tee(object):
    """stdout that also appends everything to the transcript file."""

    def __init__(self, stream, path):
        self.stream = stream
        self.fh = open(path, "a", encoding="utf-8", newline="\n")

    def write(self, data):
        self.stream.write(data)
        self.fh.write(data)
        return len(data)

    def flush(self):
        self.stream.flush()
        self.fh.flush()

    def isatty(self):
        return False

    def close(self):
        self.fh.close()


def banner(step, title, lines=()):
    # type: (int, str, Sequence[str]) -> None
    bar = "=" * 78
    print("\n%s\n STEP %d/8  %s\n%s" % (bar, step, title, bar))
    for line in lines:
        print("  " + line)
    print("")


class LeecherView(object):
    """What one leecher's log says so far (read incrementally)."""

    def __init__(self, name, path):
        self.name = name
        self.ip = LEECHERS[name][0]
        self.tail = rx.LogTail(path)
        self.pieces = set()
        self.from_ip = collections.Counter()
        self.start_ts = None      # type: Optional[float]
        self.peer_id = None       # type: Optional[str]
        self.complete = None      # type: Optional[dict]
        self.hash_fails = []      # type: List[dict]
        self.bans = []            # type: List[dict]

    def update(self):
        for ev in self.tail.poll():
            kind = ev.get("event")
            if kind == "piece_recv":
                self.pieces.add(ev.get("index"))
                self.from_ip[str(ev.get("from_ip"))] += int(ev.get("bytes") or 0)
            elif kind == "start" and isinstance(ev.get("ts"), (int, float)):
                self.start_ts = float(ev["ts"])
                self.peer_id = ev.get("peer_id")
            elif kind == "complete":
                self.complete = ev
            elif kind == "hash_fail":
                self.hash_fails.append(ev)
            elif kind == "ban":
                self.bans.append(ev)
        return self


class Swarm(object):
    """The leechers of one demo step and their logs."""

    def __init__(self, names, stage, num_pieces, seed_ip=SEED[1]):
        self.names = list(names)
        self.views = {n: LeecherView(n, os.path.join(stage, n + ".jsonl")) for n in names}
        self.num_pieces = num_pieces
        self.seed_ip = seed_ip

    def update(self):
        for v in self.views.values():
            v.update()

    def table(self, elapsed, killed=()):
        rows = ["  t=%5.1f s   %-4s %-3s %-11s %7s %7s %10s %9s  %s" % (
            elapsed, "peer", "LAN", "ip", "pieces", "% done", "seed MB", "peers MB", "state")]
        for n in self.names:
            v = self.views[n]
            seed_b = v.from_ip.get(self.seed_ip, 0)
            peer_b = sum(v.from_ip.values()) - seed_b
            if n in killed:
                state = "KILLED"
            elif v.complete is not None:
                state = "complete ok=%s" % v.complete.get("ok")
            elif v.start_ts is None:
                state = "starting"
            else:
                state = "downloading"
            if v.hash_fails:
                state += "  hash_fail x%d" % len(v.hash_fails)
            if v.bans:
                state += "  BANNED %s" % ",".join(b.get("ip", "?") for b in v.bans)
            rows.append("              %-4s %-3s %-11s %3d/%-3d %6.1f%% %10.1f %9.1f  %s" % (
                n, lan_of_ip(v.ip), v.ip, len(v.pieces), self.num_pieces,
                100.0 * len(v.pieces) / self.num_pieces, seed_b / 1e6, peer_b / 1e6, state))
        return "\n".join(rows)

    def done(self, names=None):
        return all(self.views[n].complete is not None for n in (names or self.names))

    def dist_time(self, names=None):
        names = names or self.names
        views = [self.views[n] for n in names]
        if not views or any(v.complete is None or v.start_ts is None for v in views):
            return None
        return max(float(v.complete["ts"]) for v in views) - min(v.start_ts for v in views)

    def close(self):
        for v in self.views.values():
            v.tail.close()


class Demo(object):
    def __init__(self, args, net, stage, manifest_path, manifest):
        self.args = args
        self.net = net
        self.stage = stage
        self.manifest_path = manifest_path
        self.manifest = manifest
        self.env = rx.child_env(dict(os.environ))
        self.py = sys.executable
        self.procs = []  # type: List[rx.Proc]
        self.results = {}  # type: Dict[str, object]
        self.leechers = active_leechers(N_LEECHERS)
        self.outputs = collections.OrderedDict()  # label -> path

    # -- process helpers ------------------------------------------------------------

    def start(self, host, name, argv, logname=None):
        proc = rx.start_proc(self.net[host], logname or name, argv, self.stage, self.env)
        self.procs.append(proc)
        return proc

    def stop(self, procs):
        procs = [p for p in procs if p in self.procs]
        rx.stop_procs(procs)
        for p in procs:
            self.procs.remove(p)

    def log_path(self, name):
        return os.path.join(self.stage, name + ".jsonl")

    def get_state(self):
        out = rx_run(self.net[TRACKER[0]], [self.py, "-c", _GET_JSON,
                                            "http://%s:%d/debug/state" % (TRACKER[1],
                                                                          TRACKER_PORT)])
        return json.loads(out)

    def print_state(self, label):
        state = self.get_state()
        print("  GET http://%s:%d/debug/state  (%s)" % (TRACKER[1], TRACKER_PORT, label))
        swarms = state.get("swarms", {})
        if not swarms:
            print("    (no swarms)")
        for info_hash, swarm in swarms.items():
            print("    info_hash %s...  complete %s  incomplete %s  downloaded %s"
                  % (info_hash[:16], swarm.get("complete"), swarm.get("incomplete"),
                     swarm.get("downloaded")))
            now = time.time()
            for pid, p in sorted(swarm.get("peers", {}).items(), key=lambda kv: kv[1].get("ip")):
                seen = p.get("last_seen")
                age = "%.1f s ago" % (now - seen) if isinstance(seen, (int, float)) else "?"
                print("      %s...  %-11s port %-5s left %-9s last_seen %s"
                      % (pid[:12], p.get("ip"), p.get("port"), p.get("left"), age))
        return state

    def leecher_argv(self, name, data_dir, rng_seed, extra=()):
        return rx.leecher_argv(self.py, self.manifest_path, data_dir, self.log_path(name),
                               name, rng_seed, extra=extra)

    def watch(self, swarm, t0, until, killed=(), every=TABLE_EVERY_S, on_tick=None,
              timeout=SWARM_TIMEOUT_S):
        """Print the progress table every ``every`` s until ``until()`` or timeout."""
        last = 0.0
        while True:
            swarm.update()
            if on_tick is not None:
                on_tick()
            now = time.time()
            finished = until()
            if finished or now - last >= every:
                print(swarm.table(now - t0, killed))
                last = now
            if finished:
                return True
            if now - t0 > timeout:
                print("  !! timeout after %.0f s" % timeout)
                return False
            dead = [p.name for p in self.procs
                    if p.name in swarm.names and p.name not in killed and not p.alive()
                    and swarm.views[p.name].complete is None]
            if dead:
                print("  !! leecher(s) exited before completing: %s" % dead)
                return False
            time.sleep(0.5)

    def pause(self, step):
        if self.args.step:
            try:
                input("\n[--step] press Enter to run step %d ... " % step)
            except EOFError:
                pass

    # -- steps ------------------------------------------------------------------------

    def step3(self):
        self.pause(3)
        banner(3, "Start the tracker and the seed; show /debug/state", [
            "tracker on %s:%d (Flask, announce interval 10 s, expiry %d s)"
            % (TRACKER[1], TRACKER_PORT, self.args.expiry),
            "seed on %s:%d with the whole file (peer --seed --file data/file50.bin)"
            % (SEED[1], PEER_PORT)])
        argv = rx.tracker_argv(self.py, self.log_path("tracker"), DEMO_SEED) + [
            "--expiry", str(self.args.expiry), "--reap-every", str(self.args.reap_every)]
        self.tracker = self.start(TRACKER[0], "tracker", argv)
        rx.wait_listening(self.net[TRACKER[0]], TRACKER_PORT, self.tracker)
        self.seed = self.start(SEED[0], "seed", rx.seed_argv(
            self.py, self.manifest_path, rx.DATA_FILE, self.log_path("seed"), DEMO_SEED + 4),
            logname="seed")
        rx.wait_listening(self.net[SEED[0]], PEER_PORT, self.seed)
        deadline = time.time() + 10
        while time.time() < deadline:  # the seed's started announce
            state = self.get_state()
            if any(s.get("peers") for s in state.get("swarms", {}).values()):
                break
            time.sleep(0.3)
        self.print_state("tracker + seed only")

    def step4(self):
        self.pause(4)
        banner(4, "Start 8 leechers across LANs A, B and C", [
            "leechers %s (round-robin over the 3 LANs), launched together" % " ".join(
                self.leechers),
            "table every 2 s: pieces held = verified piece_recv events; MB from the seed "
            "(%s) vs from other peers" % SEED[1]])
        swarm = Swarm(self.leechers, self.stage, self.manifest["num_pieces"])
        t0 = time.time()
        for name in self.leechers:
            self.start(name, name, self.leecher_argv(
                name, os.path.join(rx.DATA_ROOT, "s4", name), DEMO_SEED + 4))
        ok = self.watch(swarm, t0, swarm.done)
        dt = swarm.dist_time()
        self.results["p2p_dist_s"] = dt
        self.results["step4_ok"] = ok and all(
            swarm.views[n].complete.get("ok") is True for n in self.leechers)
        print("\n  p2p distribution time (max complete - min start): %s"
              % ("%.1f s" % dt if dt is not None else "n/a"))
        for name in self.leechers:
            self.outputs["step4 %s" % name] = os.path.join(rx.DATA_ROOT, "s4", name,
                                                          self.manifest["name"])
        self.print_state("all 8 complete, seeding until stopped")
        self.stop([p for p in self.procs if p.name in self.leechers])
        swarm.close()
        print("  step-4 leechers stopped (SIGTERM -> announce stopped)")

    def step5(self):
        self.pause(5)
        self.rename_logs("s4")
        ip = LEECHERS[CORRUPT_HOST][0]
        banner(5, "Integrity: a peer that corrupts %d%% of the pieces it uploads"
               % int(CORRUPT_RATE * 100), [
                   "%s (%s, LAN %s) is not one of the 8 leechers. It is started as a SECOND"
                   % (CORRUPT_HOST, ip, lan_of_ip(ip)),
                   "SEED (--seed --file) with --corrupt-rate %.1f: a leecher holding nothing"
                   % CORRUPT_RATE,
                   "would have no pieces to upload, so it would never be asked for one. As a",
                   "seed it advertises every piece and is chosen like any other uploader.",
                   "It flips one byte in ~30% of the PIECEs it sends. Each receiving leecher",
                   "checks SHA-256 per piece: hash_fail -> piece re-queued elsewhere, a strike;",
                   "3 strikes -> ban (connection closed, never reconnected).",
                   "8 fresh leechers (new data dirs) download while it is in the swarm."])
        corrupt = self.start(CORRUPT_HOST, CORRUPT_HOST, rx.peer_base_argv(
            self.py, self.manifest_path, self.log_path(CORRUPT_HOST), CORRUPT_HOST,
            DEMO_SEED + 5) + ["--seed", "--file", rx.DATA_FILE,
                              "--corrupt-rate", str(CORRUPT_RATE)])
        rx.wait_listening(self.net[CORRUPT_HOST], PEER_PORT, corrupt)
        time.sleep(1.0)  # its started announce reaches the tracker before the leechers'
        swarm = Swarm(self.leechers, self.stage, self.manifest["num_pieces"])
        t0 = time.time()
        for name in self.leechers:
            self.start(name, name, self.leecher_argv(
                name, os.path.join(rx.DATA_ROOT, "s5", name), DEMO_SEED + 5))
        ok = self.watch(swarm, t0, swarm.done)
        fails = [(n, e) for n in self.leechers for e in swarm.views[n].hash_fails]
        bans = [(n, e) for n in self.leechers for e in swarm.views[n].bans]
        print("\n  hash_fail events (%d):" % len(fails))
        for n, e in fails:
            print("    %-4s piece %3s from %s  strikes %s" % (n, e.get("index"), e.get("from_ip"),
                                                         e.get("strikes")))
        print("  ban events (%d):" % len(bans))
        for n, e in bans:
            print("    %-4s banned %s:%s (peer_id %s...) after %s strikes"
                  % (n, e.get("ip"), e.get("port"), str(e.get("peer_id"))[:12], e.get("strikes")))
        sent = self.corrupt_sent()
        print("  %s sent %d PIECEs, %d of them corrupted" % (CORRUPT_HOST, sent[0], sent[1]))
        print("\n  whole-file check of every step-5 output (python3 -m common.manifest verify):")
        bad = 0
        for name in self.leechers:
            path = os.path.join(rx.DATA_ROOT, "s5", name, self.manifest["name"])
            self.outputs["step5 %s" % name] = path
            code = subprocess.call([self.py, "-m", "common.manifest", "verify", path,
                                    self.manifest_path], cwd=rx.REPO, env=self.env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ok_log = swarm.views[name].complete and swarm.views[name].complete.get("ok")
            print("    %-4s complete.ok=%s  verify exit %d  %s"
                  % (name, ok_log, code, "OK" if code == 0 else "CORRUPT"))
            bad += code != 0
        self.results.update(hash_fails=len(fails), bans=len(bans), corrupt_outputs=bad,
                            step5_ok=ok)
        print("\n  result: %d hash_fail, %d ban, %d corrupt output files"
              % (len(fails), len(bans), bad))
        self.stop([p for p in self.procs if p.name in self.leechers or p is corrupt])
        swarm.close()

    def corrupt_sent(self):
        tail = rx.LogTail(self.log_path(CORRUPT_HOST))
        events = [e for e in tail.poll() if e.get("event") == "piece_sent"]
        tail.close()
        return len(events), sum(1 for e in events if e.get("corrupted"))

    def step6(self):
        self.pause(6)
        self.rename_logs("s5")
        size = self.manifest["size"]
        banner(6, "Churn: the seed leaves, 2 leechers are killed, the tracker expires them", [
            "the seed is restarted with --leave-after-upload-bytes %d (one full copy):" % size,
            "it announces stopped and exits once it has uploaded that much AND other",
            "peers have advertised every piece.",
            "8 fresh leechers start. After the seed has left, 2 still-downloading",
            "leechers are killed with SIGKILL, so they cannot announce 'stopped'; the",
            "tracker must expire them (no announce for %d s, reaper every %g s)."
            % (self.args.expiry, self.args.reap_every),
            "The 2 victims are chosen so the 6 survivors together still hold every",
            "piece: a piece whose only copies were on killed peers no longer exists",
            "anywhere and no protocol could finish then."])
        self.stop([self.seed])
        self.rename_logs("s5", only=["seed"])
        self.seed = self.start(SEED[0], "seed", rx.seed_argv(
            self.py, self.manifest_path, rx.DATA_FILE, self.log_path("seed"), DEMO_SEED + 6,
            extra=["--leave-after-upload-bytes", str(size)]))
        rx.wait_listening(self.net[SEED[0]], PEER_PORT, self.seed)
        time.sleep(1.0)
        swarm = Swarm(self.leechers, self.stage, self.manifest["num_pieces"])
        t0 = time.time()
        for name in self.leechers:
            self.start(name, name, self.leecher_argv(
                name, os.path.join(rx.DATA_ROOT, "s6", name), DEMO_SEED + 6))
        procs = {p.name: p for p in self.procs if p.name in self.leechers}

        seed_left = self.watch(swarm, t0, lambda: not self.seed.alive() or swarm.done())
        seed_exit = self.seed_exit_event()
        print("\n  seed exited at t=%.1f s: %s" % (time.time() - t0, seed_exit))
        victims = []  # type: List[str]
        deadline = time.time() + 60
        while seed_left and not victims and not swarm.done() and time.time() < deadline:
            swarm.update()
            victims = pick_victims(swarm, self.manifest["num_pieces"])
            if not victims:
                time.sleep(0.5)
        if not victims:
            print("  !! no pair of still-downloading leechers can be removed without losing "
                  "the last copy of a piece; killing none")
            self.results["churn_ok"] = False
            self.stop(list(procs.values()))
            swarm.close()
            return
        ids = {v: swarm.views[v].peer_id for v in victims}
        for v in victims:
            procs[v].popen.kill()  # SIGKILL: no 'stopped' announce
            procs[v].popen.wait(10)
        t_kill = time.time()
        print("  SIGKILL -> %s (pieces held: %s); survivors jointly hold all %d pieces"
              % (", ".join(victims), ", ".join("%s %d" % (v, len(swarm.views[v].pieces))
                                                for v in victims),
                 self.manifest["num_pieces"]))
        self.print_state("right after the kill: victims still listed")

        tracker_tail = rx.LogTail(self.log_path("tracker"))
        expired = []  # type: List[dict]

        def poll_expiry():
            for ev in tracker_tail.poll():
                if ev.get("event") == "expire" and ev.get("peer_id") in ids.values():
                    expired.append(ev)
                    print("  tracker log: %s" % json.dumps(ev, sort_keys=True))

        survivors = [n for n in self.leechers if n not in victims]
        ok = self.watch(swarm, t0, lambda: swarm.done(survivors) and len(expired) >= 2,
                        killed=victims, on_tick=poll_expiry,
                        timeout=max(SWARM_TIMEOUT_S, time.time() - t0 + 120))
        tracker_tail.close()
        print("\n  both victims expired %.1f s after the kill" % (
            max(float(e["ts"]) for e in expired) - t_kill) if len(expired) >= 2
              else "\n  !! only %d of 2 victims expired" % len(expired))
        self.print_state("after expiry: victims gone")
        dt = swarm.dist_time(survivors)
        all_ok = ok and all(swarm.views[n].complete is not None
                            and swarm.views[n].complete.get("ok") is True for n in survivors)
        print("  survivors %s: %s (distribution time %s)" % (
            " ".join(survivors), "all complete, ok=true" if all_ok else "NOT all complete",
            "%.1f s" % dt if dt is not None else "n/a"))
        self.results.update(churn_ok=all_ok and len(expired) >= 2, churn_victims=victims,
                            churn_expired=len(expired), seed_exit=seed_exit)
        for name in survivors:
            self.outputs["step6 %s" % name] = os.path.join(rx.DATA_ROOT, "s6", name,
                                                          self.manifest["name"])
        self.stop([p for p in self.procs if p.name in self.leechers])
        swarm.close()

    def seed_exit_event(self):
        tail = rx.LogTail(self.log_path("seed"))
        exits = [e for e in tail.poll() if e.get("event") == "exit"]
        tail.close()
        if not exits:
            return None
        e = exits[-1]
        return {k: e.get(k) for k in ("reason", "uploaded", "pieces_confirmed") if k in e}

    def step7(self):
        self.pause(7)
        self.rename_logs("s6")
        banner(7, "sha256sum of every output against the original", [
            "steps 4, 5 and the 6 churn survivors (the killed victims' partial files are",
            "not outputs and are left out)"])
        paths = [rx.DATA_FILE] + list(self.outputs.values())
        proc = subprocess.run(["sha256sum", "--"] + paths, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True)
        sums = {}
        for line in proc.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                sums[parts[1].lstrip("*")] = parts[0]
        want = sums.get(rx.DATA_FILE)
        print("  %s  %s  (original)" % (want, os.path.relpath(rx.DATA_FILE, rx.REPO)))
        mismatches = 0
        for label, path in self.outputs.items():
            got = sums.get(path)
            same = got is not None and got == want
            mismatches += not same
            print("  %s  %-34s %-12s %s" % (got or "-" * 64, path, label, "MATCH" if same
                                           else "MISMATCH"))
        print("\n  %d outputs, %d mismatches" % (len(self.outputs), mismatches))
        self.results.update(sha_outputs=len(self.outputs), sha_mismatches=mismatches,
                            original_sha_ok=want == self.manifest["file_sha256"])

    def step8(self):
        self.pause(8)
        banner(8, "Client-server baseline with the same 8 leechers", [
            "the p2p seed stops; cs_server serves the file over HTTP from %s:%d and the"
            % (SEED[1], CS_PORT),
            "same 8 hosts download it with cs_client (no tracker, no peer uploads)"])
        self.stop([p for p in self.procs if p.name == "seed"])
        server = self.start(SEED[0], "cs_server", rx.cs_server_argv(
            self.py, rx.DATA_FILE, self.log_path("cs_server")))
        rx.wait_listening(self.net[SEED[0]], CS_PORT, server)
        swarm = Swarm(self.leechers, self.stage, self.manifest["num_pieces"])
        logs = {}
        t0 = time.time()
        for name in self.leechers:
            log = self.log_path("cs_" + name)
            logs[name] = log
            self.start(name, "cs_" + name, rx.cs_client_argv(
                self.py, self.manifest_path, self.manifest["name"],
                os.path.join(rx.DATA_ROOT, "s8", name, self.manifest["name"]), log, name))
            swarm.views[name] = LeecherView(name, log)
        # cs_client logs progress every MiB rather than pieces: show MB received.
        last = 0.0
        while True:
            for v in swarm.views.values():
                for ev in v.tail.poll():
                    if ev.get("event") == "progress":
                        v.from_ip[SEED[1]] = int(ev.get("bytes") or 0)
                    elif ev.get("event") == "start":
                        v.start_ts = float(ev["ts"]) if isinstance(ev.get("ts"), (int, float)) else None
                    elif ev.get("event") == "complete":
                        v.complete = ev
                        v.from_ip[SEED[1]] = int(ev.get("total_bytes") or 0)
            now = time.time()
            if swarm.done() or now - last >= TABLE_EVERY_S:
                print("  t=%5.1f s  " % (now - t0) + "  ".join(
                    "%s %5.1f MB%s" % (n, swarm.views[n].from_ip[SEED[1]] / 1e6,
                                       "*" if swarm.views[n].complete else "")
                    for n in self.leechers))
                last = now
            if swarm.done() or now - t0 > SWARM_TIMEOUT_S:
                break
            time.sleep(0.5)
        cs_dt = swarm.dist_time()
        cs_ok = swarm.done() and all(v.complete.get("ok") is True for v in swarm.views.values())
        self.results.update(cs_dist_s=cs_dt, cs_ok=cs_ok)
        swarm.close()
        self.stop([p for p in self.procs if p.name.startswith("cs_")])
        f_bits = self.manifest["size"] * 8.0
        n = N_LEECHERS
        bound_cs = max(n * f_bits / 20e6, f_bits / 100e6)
        bound_p2p = max(f_bits / 20e6, f_bits / 100e6, n * f_bits / (20e6 + n * 5e6))
        p2p_dt = self.results.get("p2p_dist_s")
        print("\n  %-16s %12s %14s %8s" % ("N = 8", "measured", "K&R bound", "ratio"))
        for label, dt, bound in (("client-server", cs_dt, bound_cs), ("p2p (step 4)", p2p_dt,
                                                                       bound_p2p)):
            print("  %-16s %12s %12.1f s %8s" % (
                label, "%.1f s" % dt if dt is not None else "n/a", bound,
                "%.2f" % (dt / bound) if dt is not None else "n/a"))
        if cs_dt and p2p_dt:
            print("  p2p was %.2fx faster than client-server" % (cs_dt / p2p_dt))

    # -- logs ----------------------------------------------------------------------------

    def rename_logs(self, prefix, only=None):
        """Keep each step's leecher logs apart: <name>.jsonl -> <prefix>_<name>.jsonl."""
        names = only if only is not None else self.leechers + [CORRUPT_HOST]
        for name in names:
            for ext in (".jsonl", ".out"):
                src = os.path.join(self.stage, name + ext)
                if os.path.isfile(src):
                    os.replace(src, os.path.join(self.stage, "%s_%s%s" % (prefix, name, ext)))


def pick_victims(swarm, num_pieces):
    # type: (Swarm, int) -> List[str]
    """Two incomplete leechers whose removal leaves every piece held by a survivor."""
    pending = [n for n in swarm.names if swarm.views[n].complete is None]
    for i, a in enumerate(pending):
        for b in pending[i + 1:]:
            held = set()
            for n in swarm.names:
                if n not in (a, b):
                    held |= swarm.views[n].pieces
            if len(held) == num_pieces:
                return [a, b]
    return []


def rx_run(node, argv):
    from topo.netconf import run_checked
    return run_checked(node, argv)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sudo python3 -m demo.run_demo",
                                     description="live P2P swarm demo (spec 11.4)")
    parser.add_argument("--step", action="store_true", help="pause before every step")
    parser.add_argument("--quick", action="store_true",
                        help="tracker expiry 15 s / reaper 2 s instead of 30 s / 5 s")
    parser.add_argument("--out", default=os.path.join(rx.REPO, "results", "demo"))
    args = parser.parse_args(argv)
    args.expiry = 15 if args.quick else 30
    args.reap_every = 2 if args.quick else 5
    if os.geteuid() != 0:
        print("run_demo must run as root (Mininet)", file=sys.stderr)
        return 2
    os.chdir(rx.REPO)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    st = os.stat(rx.REPO)
    owner = (st.st_uid, st.st_gid)
    transcript = os.path.join(out, "demo_%s.log" % stamp)
    run_dir = os.path.join(out, "demo_%s" % stamp)
    stage = os.path.join(STAGE_ROOT, stamp)
    tee = Tee(sys.stdout, transcript)
    sys.stdout = tee
    net = None
    demo = None
    try:
        from mininet.log import setLogLevel
        from topo import evidence, impair
        from topo.topo import build_net, summary
        setLogLevel("warning")
        print("P2P swarm live demo %s  (transcript %s)" % (stamp, transcript))
        print("load average %s on %d CPUs" % (" ".join("%.2f" % x for x in os.getloadavg()),
                                               os.cpu_count()))

        if args.step:
            try:
                input("\n[--step] press Enter to run step 1 ... ")
            except EOFError:
                pass
        banner(1, "Build the topology and show routing evidence", [
            "2 routers, 3 LANs, tbf caps (leecher up 5 / down 100, seed up 20 Mbit/s),",
            "transit r1-eth2 <-> r2-eth1 netem rate 100mbit, no delay, no loss.",
            "All 16 leecher hosts are created; the 8 active leechers are %s,"
            % " ".join(active_leechers(N_LEECHERS)),
            "%s hosts the corrupt peer in step 5, the rest stay idle." % CORRUPT_HOST])
        rx.mn_cleanup()
        rx.clear_dir(rx.DATA_ROOT)
        rx.ensure_private_dir(STAGE_ROOT)
        rx.clear_dir(stage)
        net = build_net(16, "p2p")
        impair.apply_transit(net, 0, 0)
        print(summary(net))
        print("")
        impair.show_qdiscs(net)
        print("")
        evidence.collect_routing(net, os.path.join(run_dir, "evidence"))

        if args.step:
            try:
                input("\n[--step] press Enter to run step 2 ... ")
            except EOFError:
                pass
        manifest_path = os.path.join(run_dir, "file50.manifest.json")
        banner(2, "Create the manifest and show it", [
            "python3 -m common.manifest create data/file50.bin -o %s"
            % os.path.relpath(manifest_path, rx.REPO)])
        made = subprocess.run([sys.executable, "-m", "common.manifest", "create", rx.DATA_FILE,
                               "-o", manifest_path], check=True, cwd=rx.REPO,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True)
        if made.stdout.strip():
            print(made.stdout.rstrip())
        from common.manifest import load_manifest
        manifest = load_manifest(manifest_path)
        shown = dict(manifest)
        hashes = shown.pop("piece_hashes")
        shown["piece_hashes"] = hashes[:3] + ["... %d more ..." % (len(hashes) - 3)]
        print(json.dumps(shown, indent=2))
        print("  %d pieces x %d bytes = %d bytes; info_hash = sha256 of the canonical JSON"
              % (manifest["num_pieces"], manifest["piece_size"], manifest["size"]))

        demo = Demo(args, net, stage, manifest_path, manifest)
        demo.step3()
        demo.step4()
        demo.step5()
        demo.step6()
        demo.step7()
        demo.step8()

        r = demo.results
        print("\n" + "=" * 78 + "\n SUMMARY\n" + "=" * 78)
        print("  p2p dist %s s | cs dist %s s" % (_fmt(r.get("p2p_dist_s")),
                                                  _fmt(r.get("cs_dist_s"))))
        print("  integrity: %s hash_fail, %s ban, %s corrupt outputs -> %s"
              % (r.get("hash_fails"), r.get("bans"), r.get("corrupt_outputs"),
                 "PASS" if r.get("hash_fails", 0) >= 1 and r.get("bans", 0) >= 1
                 and r.get("corrupt_outputs") == 0 else "FAIL"))
        print("  churn: victims %s, expired %s, survivors all ok -> %s"
              % (r.get("churn_victims"), r.get("churn_expired"),
                 "PASS" if r.get("churn_ok") else "FAIL"))
        print("  sha256: %s outputs, %s mismatches" % (r.get("sha_outputs"),
                                                       r.get("sha_mismatches")))
        with open(os.path.join(run_dir, "demo_results.json"), "w") as fh:
            json.dump(r, fh, indent=1, sort_keys=True, default=str)
        passed = (r.get("hash_fails", 0) >= 1 and r.get("bans", 0) >= 1
                  and r.get("corrupt_outputs") == 0 and r.get("churn_ok")
                  and r.get("sha_mismatches") == 0 and r.get("cs_ok") and r.get("step4_ok"))
        return 0 if passed else 1
    except Exception:
        # Print into the transcript (stdout is the Tee here), not only to stderr.
        print("\nDEMO STOPPED by an error; cleaning up. Rerun after `sudo mn -c`.")
        traceback.print_exc(file=sys.stdout)
        return 1
    finally:
        if demo is not None:
            rx.stop_procs([p for p in demo.procs if p.name != "tracker"])
            rx.stop_procs([p for p in demo.procs if p.name == "tracker"])
        if net is not None:
            try:
                net.stop()
            except Exception as exc:
                print("net.stop: %r" % exc)
        try:
            os.makedirs(run_dir, exist_ok=True)
            if os.path.isdir(stage):
                for entry in sorted(os.listdir(stage)):
                    src = os.path.join(stage, entry)
                    if os.path.isfile(src) and not os.path.islink(src):
                        shutil.copyfile(src, os.path.join(run_dir, entry))
                shutil.rmtree(stage)
            rx.clear_dir(rx.DATA_ROOT)
        except Exception as exc:
            print("copying demo logs: %r" % exc)
        print("logs: %s\ntranscript: %s" % (run_dir, transcript))
        sys.stdout = tee.stream
        tee.close()
        for path in (run_dir, transcript):
            try:
                rx.chown_tree(out, path, owner[0], owner[1])
            except Exception as exc:
                print("chown %s: %r" % (path, exc))


def _fmt(x):
    return "%.1f" % x if isinstance(x, (int, float)) else "n/a"


if __name__ == "__main__":
    sys.exit(main())
