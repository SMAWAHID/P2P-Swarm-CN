#!/usr/bin/env python3
"""Start the swarm in one go, show what happens, then hand over the Mininet CLI.

Run as root:  bash start.sh [--n 4] [--cs] [--loss 5] [--delay 100] [--no-cli]

1. builds the topology (2 routers, 3 LANs) and prints routes + a ping across both routers
2. starts the tracker and the seed and prints the tracker's table
3. starts N leechers and prints a progress table every 2 s until all are complete
4. checks every downloaded file's SHA-256 against the original
5. (--cs) runs the client-server baseline with the same leechers and compares the times
6. opens the mininet> prompt with everything still running, so you can look around or
   try to break it (kill a peer, kill the seed, ...). `exit` stops everything.

Reuses the demo's helpers (demo/run_demo.py, experiments/run_experiment.py), so the
programs are started exactly as in the demo and the experiments.
"""
import argparse
import os
import shlex
import shutil
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.abspath(__file__))
os.chdir(REPO)
sys.path.insert(0, REPO)

from common.addressing import (CS_PORT, LEECHERS, PEER_PORT, SEED, TRACKER,  # noqa: E402
                               TRACKER_PORT, active_leechers, lan_of_ip)
from experiments import run_experiment as rx  # noqa: E402
from demo.run_demo import Demo, LeecherView, Swarm, rx_run, TABLE_EVERY_S  # noqa: E402

STAGE_ROOT = "/tmp/p2p-start"
RNG_SEED = 20261130
CS_TIMEOUT_S = 900.0


def banner(n, title, lines=()):
    bar = "=" * 78
    print("\n%s\n %d. %s\n%s" % (bar, n, title, bar))
    for line in lines:
        print("  " + line)
    print("", flush=True)


def ensure_test_file():
    if os.path.isfile(rx.DATA_FILE) and os.path.isfile(rx.MANIFEST_FILE):
        return
    print("data/file50.bin or its manifest is missing: running `make testfile manifest`")
    subprocess.run(["make", "testfile", "manifest"], cwd=REPO, check=True)


def run_cs(demo, leechers, stage, manifest):
    """Client-server baseline on the same hosts; returns the distribution time or None."""
    server = demo.start(SEED[0], "cs_server", rx.cs_server_argv(
        demo.py, rx.DATA_FILE, demo.log_path("cs_server")))
    rx.wait_listening(demo.net[SEED[0]], CS_PORT, server)
    swarm = Swarm(leechers, stage, manifest["num_pieces"])
    t0 = time.time()
    for name in leechers:
        log = demo.log_path("cs_" + name)
        demo.start(name, "cs_" + name, rx.cs_client_argv(
            demo.py, demo.manifest_path, manifest["name"],
            os.path.join(stage, "data_cs", name, manifest["name"]), log, name))
        swarm.views[name] = LeecherView(name, log)
    last = 0.0
    while True:
        for v in swarm.views.values():
            for ev in v.tail.poll():
                kind = ev.get("event")
                if kind == "progress":
                    v.from_ip[SEED[1]] = int(ev.get("bytes") or 0)
                elif kind == "start" and isinstance(ev.get("ts"), (int, float)):
                    v.start_ts = float(ev["ts"])
                elif kind == "complete":
                    v.complete = ev
                    v.from_ip[SEED[1]] = int(ev.get("total_bytes") or 0)
        now = time.time()
        if swarm.done() or now - last >= TABLE_EVERY_S:
            print("  t=%5.1f s  " % (now - t0) + "  ".join(
                "%s %5.1f MB%s" % (n, swarm.views[n].from_ip[SEED[1]] / 1e6,
                                   " done" if swarm.views[n].complete else "")
                for n in leechers), flush=True)
            last = now
        if swarm.done():
            break
        if now - t0 > CS_TIMEOUT_S:
            print("  !! client-server timeout after %.0f s" % CS_TIMEOUT_S)
            break
        time.sleep(0.5)
    dt = swarm.dist_time()
    ok = swarm.done() and all(v.complete.get("ok") is True for v in swarm.views.values())
    swarm.close()
    demo.stop([p for p in demo.procs if p.name.startswith("cs_")])
    print("  client-server: every file ok = %s" % ok)
    return dt


def kr_bounds(n, size_bytes, us=20e6, ui=5e6, dmin=100e6):
    """Kurose & Ross minimum distribution times (seconds) with our link caps."""
    f = size_bytes * 8.0
    return max(n * f / us, f / dmin), max(f / us, f / dmin, n * f / (us + n * ui))


def print_cli_help(demo, leechers, stage, manifest):
    pids = ["%s=%d" % (p.name, p.popen.pid) for p in demo.procs if p.alive()]
    first = leechers[0]
    # --port 6882: the first leecher on this host still listens on 6881 (the later flag wins)
    restart = " ".join(shlex.quote(a) for a in rx.leecher_argv(
        "python3", demo.manifest_path, os.path.join(stage, "data_again", first),
        demo.log_path(first + "_again"), first + "_again", RNG_SEED,
        extra=("--port", str(PEER_PORT + 1))))
    lines = [
        "Everything is still running. Type commands at mininet> ONE LINE AT A TIME:",
        "",
        "  %s tail -2 %s" % (first, demo.log_path(first)),
        "  tracker curl -s --noproxy '*' http://%s:%d/debug/state" % (TRACKER[1], TRACKER_PORT),
        "  r1 ip route",
        "  %s ping -c 2 %s" % (leechers[-1], TRACKER[1]),
        "  %s sha256sum %s" % (first, os.path.join(stage, "data", first, manifest["name"])),
        "",
        "Process ids (Mininet hosts share one PID space, so `kill` works from any host):",
        "  " + "  ".join(pids),
        "Try to break it, then watch the logs and the tracker table, e.g.",
    ]
    if demo.seed.alive():
        lines.append("  seed kill %d        # the seed leaves" % demo.seed.popen.pid)
    lines += [
        "  tracker kill %d     # the tracker dies: what happens to running and new peers?"
        % demo.tracker.popen.pid,
        "Download again on %s while the swarm runs (Ctrl+C at mininet> does not stop it;"
        % first,
        "it runs until done, then keeps seeding until you `exit`):",
        "  %s %s > /dev/null 2>&1 &" % (first, restart),
        "",
        "exit   stops every process of this run and the network.",
        "Logs: %s" % stage,
    ]
    print("\n".join(lines), flush=True)


def stop_leftovers(stage):
    """Stop processes the user started from the CLI hints: only those naming this run's stage."""
    out = subprocess.run(["pgrep", "-af", stage], stdout=subprocess.PIPE,
                         universal_newlines=True).stdout
    mine = []
    for line in out.splitlines():
        pid, _, cmd = line.partition(" ")
        if ("peer.peer" in cmd or "tracker.tracker" in cmd or "baseline.cs_" in cmd) \
                and stage in cmd and int(pid) != os.getpid():
            mine.append((int(pid), cmd))
    for pid, cmd in mine:
        print("stopping leftover %d: %s" % (pid, cmd[:100]))
        try:
            os.kill(pid, 15)
        except OSError:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(prog="bash start.sh", description=__doc__.split("\n")[0])
    parser.add_argument("--n", type=int, default=4, help="number of leechers, 1..16 (default 4)")
    parser.add_argument("--cs", action="store_true",
                        help="after P2P, run the client-server baseline and compare")
    parser.add_argument("--loss", type=float, default=0.0,
                        help="transit loss %% (E2 used 0, 2, 5 with --delay 10 --n 8)")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="transit one-way delay in ms (E3 used 10, 50, 100 with --n 8)")
    parser.add_argument("--no-cli", action="store_true", help="exit instead of opening mininet>")
    args = parser.parse_args(argv)
    if not 1 <= args.n <= 16:
        parser.error("--n must be 1..16")
    if os.geteuid() != 0:
        print("Run as root: open WSL with `wsl -u root`, then `bash start.sh`", file=sys.stderr)
        return 2
    sys.stdout.reconfigure(line_buffering=True)
    ensure_test_file()

    from mininet.cli import CLI
    from mininet.log import setLogLevel
    from common.manifest import load_manifest
    from topo import impair
    from topo.topo import build_net, summary

    setLogLevel("warning")
    manifest = load_manifest(rx.MANIFEST_FILE)
    leechers = active_leechers(args.n)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    stage = os.path.join(STAGE_ROOT, stamp)
    net = demo = None
    try:
        banner(1, "Build the network", [
            "2 Linux routers, LAN A 10.0.1.0/24, LAN B 10.0.2.0/24, LAN C 10.0.3.0/24,",
            "transit 10.0.12.0/30. Leechers upload 5 Mbit/s, the seed 20 Mbit/s.",
            "transit: delay %g ms one way, loss %g %%" % (args.delay, args.loss)])
        rx.mn_cleanup()
        rx.ensure_private_dir(STAGE_ROOT)
        rx.clear_dir(stage)
        net = build_net(args.n, "p2p")
        impair.apply_transit(net, args.delay, args.loss)
        print(summary(net))
        for r in ("r1", "r2"):
            print("\n%s ip route:\n%s" % (r, rx_run(net[r], ["ip", "route"]).rstrip()))
        far = leechers[-1]
        print("\n%s (LAN %s) ping -> tracker %s:" % (far, lan_of_ip(LEECHERS[far][0]), TRACKER[1]))
        print(rx_run(net[far], ["ping", "-c", "2", TRACKER[1]]).rstrip())

        banner(2, "Start the tracker and the seed", [
            "tracker  %s:%d  (HTTP; peers announce every 10 s, silent peers expire after 30 s)"
            % (TRACKER[1], TRACKER_PORT),
            "seed     %s:%d  (holds all %d pieces of %s, %d bytes)"
            % (SEED[1], PEER_PORT, manifest["num_pieces"], manifest["name"], manifest["size"])])
        dargs = argparse.Namespace(step=False, expiry=30, reap_every=5)
        demo = Demo(dargs, net, stage, rx.MANIFEST_FILE, manifest)
        demo.leechers = leechers
        demo.tracker = demo.start(TRACKER[0], "tracker", rx.tracker_argv(
            demo.py, demo.log_path("tracker"), RNG_SEED))
        rx.wait_listening(net[TRACKER[0]], TRACKER_PORT, demo.tracker)
        demo.seed = demo.start(SEED[0], "seed", rx.seed_argv(
            demo.py, rx.MANIFEST_FILE, rx.DATA_FILE, demo.log_path("seed"), RNG_SEED))
        rx.wait_listening(net[SEED[0]], PEER_PORT, demo.seed)
        deadline = time.time() + 10
        while time.time() < deadline:  # wait for the seed's first announce
            if any(s.get("peers") for s in demo.get_state().get("swarms", {}).values()):
                break
            time.sleep(0.3)
        demo.print_state("tracker + seed")

        banner(3, "Start %d leechers: %s" % (args.n, " ".join(leechers)), [
            "pieces = verified pieces held; 'seed MB' came from the seed, 'peers MB' from",
            "other leechers. The second number growing is the whole point of P2P."])
        swarm = Swarm(leechers, stage, manifest["num_pieces"])
        t0 = time.time()
        for name in leechers:
            demo.start(name, name, demo.leecher_argv(
                name, os.path.join(stage, "data", name), RNG_SEED))
        ok = demo.watch(swarm, t0, swarm.done)
        p2p_dt = swarm.dist_time()
        swarm.close()
        print("\n  P2P distribution time (last finish - first start): %s"
              % ("%.1f s" % p2p_dt if p2p_dt is not None else "n/a"))
        if not ok:
            print("  !! the swarm did not finish; see the .out files in %s" % stage)

        banner(4, "Check every downloaded file against the original")
        want = manifest["file_sha256"]
        print("  original  %s" % want)
        bad = 0
        for name in leechers:
            path = os.path.join(stage, "data", name, manifest["name"])
            got = rx.sha256_file(path) if os.path.isfile(path) else None
            bad += got != want
            print("  %-8s  %s  %s" % (name, got or "-" * 64, "MATCH" if got == want else "MISMATCH"))
        print("\n  %d files, %d mismatches" % (len(leechers), bad))
        demo.print_state("after the download: leechers now seed too")

        if args.cs:
            banner(5, "Client-server baseline with the same %d leechers" % args.n, [
                "P2P leechers and the seed stop; one HTTP server on the seed (%s:%d) sends"
                % (SEED[1], CS_PORT),
                "the whole file to every leecher. Nobody else uploads."])
            demo.stop([p for p in demo.procs if p.name in leechers or p.name == "seed"])
            cs_dt = run_cs(demo, leechers, stage, manifest)
            b_cs, b_p2p = kr_bounds(args.n, manifest["size"])
            print("\n  %-15s %10s %12s" % ("N = %d" % args.n, "measured", "K&R bound"))
            for label, dt, b in (("client-server", cs_dt, b_cs), ("P2P", p2p_dt, b_p2p)):
                print("  %-15s %10s %10.1f s" % (label, "%.1f s" % dt if dt else "n/a", b))
            if cs_dt and p2p_dt:
                print("  P2P was %.2fx faster" % (cs_dt / p2p_dt))
            if not args.no_cli:
                print("\n  (the P2P seed and leechers were stopped for the baseline; the")
                print("   tracker is still up. Start peers again from mininet> if you like.)")

        if args.no_cli:
            return 0 if ok and bad == 0 else 1
        banner(6 if args.cs else 5, "Your turn: the mininet> prompt")
        print_cli_help(demo, leechers, stage, manifest)
        CLI(net)
        return 0 if ok and bad == 0 else 1
    except KeyboardInterrupt:
        print("\nstopped with Ctrl+C")
        return 130
    finally:
        print("\ncleaning up ...", flush=True)
        if demo is not None:
            rx.stop_procs([p for p in demo.procs if p.name != "tracker"])
            rx.stop_procs([p for p in demo.procs if p.name == "tracker"])
        if os.path.isdir(stage):
            stop_leftovers(stage)
        if net is not None:
            try:
                net.stop()
            except Exception as exc:
                print("net.stop: %r" % exc)
        for sub in ("data", "data_cs", "data_again"):  # 50 MiB per leecher; keep only logs
            path = os.path.join(stage, sub)
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
        if os.path.isdir(stage):
            print("logs kept in %s" % stage)


if __name__ == "__main__":
    sys.exit(main())
