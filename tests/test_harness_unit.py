"""Unit tests for the pure helpers of experiments.run_experiment (no root, no Mininet)."""
import json
import os

import pytest

from experiments import run_experiment as rx
from experiments.conditions import get_conditions, rng_seed_for


def test_log_tail_reads_only_appended_complete_lines(tmp_path):
    path = str(tmp_path / "p1.jsonl")
    tail = rx.LogTail(path)
    assert tail.poll() == []  # file not created yet
    with open(path, "wb") as fh:
        fh.write(b'{"event": "start", "ts": 1.0}\n{"event": "piece_')
        fh.flush()
        assert [e["event"] for e in tail.poll()] == ["start"]
        assert tail.poll() == []  # partial line held back, nothing re-read
        fh.write(b'recv", "ts": 2.0}\nnot json\n\n[1]\n')
        fh.flush()
        assert [e["event"] for e in tail.poll()] == ["piece_recv"]
        assert tail.bad_lines == 2
        fh.write(b'{"event": "complete", "ts": 3.0, "ok": true}\n')
        fh.flush()
        events = tail.poll()
    assert events == [{"event": "complete", "ts": 3.0, "ok": True}]
    tail.close()
    tail.close()  # idempotent


def test_log_tail_position_advances(tmp_path):
    """Each poll reads from where the previous one stopped (no whole-file re-read)."""
    path = str(tmp_path / "x.jsonl")
    with open(path, "w") as fh:
        fh.write('{"event": "a"}\n' * 1000)
    tail = rx.LogTail(path)
    assert len(tail.poll()) == 1000
    assert tail._fh.tell() == os.path.getsize(path)
    assert tail.poll() == []
    tail.close()


def test_run_rel_dir_matches_contract():
    assert rx.run_rel_dir("E1", "N8", "p2p", 2) == os.path.join("raw", "E1", "N8", "p2p", "run2")


def test_plan_runs_interleaves_modes_and_covers_matrix():
    conds = get_conditions("all")
    plan = rx.plan_runs(conds, ["cs", "p2p"], 3)
    assert len(plan) == 60
    assert len({(c["exp"], c["cond_id"], m, r) for c, m, r in plan}) == 60
    first = [(c["cond_id"], m, r) for c, m, r in plan[:4]]
    assert first == [("N2", "cs", 1), ("N2", "p2p", 1), ("N2", "cs", 2), ("N2", "p2p", 2)]


def test_select_conditions():
    assert [c["cond_id"] for c in rx.select_conditions("E2")] == ["loss0", "loss2", "loss5"]
    assert [c["cond_id"] for c in rx.select_conditions("E1", "N16")] == ["N16"]
    with pytest.raises(ValueError):
        rx.select_conditions("E1", "loss5")


def test_argv_builders_are_lists_without_shell():
    log = "/tmp/p2p-run/x y/p1.jsonl"  # a space must stay inside one argument
    argvs = [
        rx.tracker_argv("python3", log, 7),
        rx.seed_argv("python3", "m.json", "data/file50.bin", log, 7),
        rx.leecher_argv("python3", "m.json", "/tmp/p2p/p1", log, "p1", 7),
        rx.cs_server_argv("python3", "data/file50.bin", log),
        rx.cs_client_argv("python3", "m.json", "file50.bin", "/tmp/p2p/p1/file50.bin", log, "p1"),
        rx.tcpdump_argv("/tmp/p2p-run/x/transit.pcap"),
    ]
    for argv in argvs:
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
    assert log in argvs[0]
    leecher = argvs[2]
    assert leecher[leecher.index("--linger") + 1] == "0"
    assert leecher[leecher.index("--rng-seed") + 1] == "7"
    assert leecher[leecher.index("--tracker") + 1] == "http://10.0.1.10:8000"
    assert "--seed" in argvs[1] and "--seed" not in leecher
    assert argvs[4][argvs[4].index("--url") + 1] == "http://10.0.1.20:8080/file50.bin"
    td = argvs[5]
    assert td[td.index("-i") + 1] == "r1-eth2" and td[td.index("-s") + 1] == "96"


def test_parse_counters():
    assert rx.parse_counters("90\n266\n") == {"tx": 90, "rx": 266}
    for bad in ("", "1", "1 2 3", "x 2", "-1 2"):
        with pytest.raises(ValueError):
            rx.parse_counters(bad)


def test_parse_tcpdump_stats():
    text = ("tcpdump: listening on r1-eth2, link-type EN10MB (Ethernet), snapshot length 96 bytes\n"
            "34310 packets captured\n34312 packets received by filter\n2 packets dropped by kernel\n")
    assert rx.parse_tcpdump_stats(text) == {"captured": 34310, "received_by_filter": 34312,
                                            "dropped_by_kernel": 2}
    assert rx.parse_tcpdump_stats("")["captured"] is None


def test_dist_time():
    assert rx.dist_time({"a": 10.0, "b": 11.0}, {"a": 50.0, "b": 60.0}) == 50.0
    assert rx.dist_time({"a": 10.0, "b": 11.0}, {"a": 50.0}) is None
    assert rx.dist_time({}, {}) is None


def test_meta_status(tmp_path):
    path = str(tmp_path / "meta.json")
    assert rx.meta_status(path) is None
    rx.write_json_atomic(path, {"status": "ok"})
    assert rx.meta_status(path) == "ok"
    with open(path, "w") as fh:
        fh.write("{trunc")
    assert rx.meta_status(path) is None


def test_child_env_strips_proxies():
    env = rx.child_env({"PATH": "/bin", "http_proxy": "http://x", "HTTPS_PROXY": "y",
                        "NO_PROXY": "z", "HOME": "/root"})
    assert env["PATH"] == "/bin" and env["HOME"] == "/root"
    assert not any(k.lower().endswith("_proxy") for k in env)


def test_clear_dir_empties_without_following_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    target = tmp_path / "p2p"
    (target / "p1").mkdir(parents=True)
    (target / "p1" / "file50.bin").write_bytes(b"x")
    (target / "stray.txt").write_text("x")
    os.symlink(str(outside), str(target / "link"))
    rx.clear_dir(str(target))
    assert os.listdir(str(target)) == []
    assert (outside / "keep.txt").read_text() == "keep"  # link removed, not followed

    linked = tmp_path / "linked"
    os.symlink(str(outside), str(linked))
    with pytest.raises(ValueError):
        rx.clear_dir(str(linked))
    assert (outside / "keep.txt").exists()

    fresh = tmp_path / "fresh"
    rx.clear_dir(str(fresh))
    assert fresh.is_dir()


def test_ensure_private_dir_refuses_unsafe_dirs(tmp_path):
    good = tmp_path / "ok"
    rx.ensure_private_dir(str(good))
    assert good.is_dir() and not (os.stat(str(good)).st_mode & 0o022)
    rx.ensure_private_dir(str(good))  # existing and safe: fine

    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(str(loose), 0o777)
    with pytest.raises(ValueError):
        rx.ensure_private_dir(str(loose))
    with pytest.raises(ValueError):
        rx.clear_dir(str(loose))

    afile = tmp_path / "afile"
    afile.write_text("x")
    with pytest.raises(ValueError):
        rx.ensure_private_dir(str(afile))

    real = tmp_path / "real"
    real.mkdir()
    os.symlink(str(real), str(tmp_path / "via_link"))
    with pytest.raises(ValueError):  # the parent is a symlink
        rx.ensure_private_dir(str(tmp_path / "via_link" / "child"))
    assert not (real / "child").exists()


def test_chown_tree_stays_inside_top(tmp_path):
    top = tmp_path / "results"
    run = top / "raw" / "E1" / "N2" / "cs" / "run1"
    run.mkdir(parents=True)
    (run / "meta.json").write_text("{}")
    uid, gid = os.getuid(), os.getgid()  # chown to ourselves: allowed without root
    # run1 + meta.json, then cs, N2, E1, raw, results
    assert rx.chown_tree(str(top), str(run), uid, gid) == 7
    assert rx.chown_tree(str(top), str(top), uid, gid) == 7
    with pytest.raises(ValueError):
        rx.chown_tree(str(run), str(top), uid, gid)
    with pytest.raises(ValueError):
        rx.chown_tree(str(top), str(tmp_path / "resultsX"), uid, gid)


def test_base_meta_has_contract_fields():
    manifest = {"size": 52428800, "piece_size": 262144, "file_sha256": "a" * 64,
                "info_hash": "b" * 64, "name": "file50.bin"}
    cond = rx.select_conditions("E1", "N8")[0]
    meta = rx.base_meta(cond, "p2p", 1, rng_seed_for("E1", "N8", "p2p", 1), manifest)
    contract = ["exp", "cond_id", "mode", "run", "n", "delay_ms", "loss_pct", "x_value",
                "x_label", "rng_seed", "file_size", "piece_size", "start_time", "end_time",
                "status", "error", "leechers", "seed_ip", "transit_bytes_before",
                "transit_bytes_after", "transit_iface", "transit_rate_mbps", "u_s_mbps",
                "u_i_mbps", "d_min_mbps"]
    assert all(k in meta for k in contract)
    assert meta["status"] == "error"  # until the run proves otherwise
    assert list(meta["leechers"]) == ["p1", "p6", "p12", "p2", "p7", "p13", "p3", "p8"]
    assert meta["leechers"]["p12"] == "10.0.3.101" and meta["seed_ip"] == "10.0.1.20"
    assert meta["transit_iface"] == "r1-eth2" and meta["leecher_linger"] == 0
    json.dumps(meta)  # serialisable


def test_main_refuses_without_root(capsys):
    if os.geteuid() == 0:
        pytest.skip("running as root")
    assert rx.main(["--exp", "E1"]) == 2
