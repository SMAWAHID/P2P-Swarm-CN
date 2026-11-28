"""Tests for tracker/tracker.py using the Flask test client."""
import json
import random
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from common.logutil import EventLogger, read_events
from tracker.tracker import create_app

IH = "ab" * 32
IH2 = "cd" * 32


def pid(n):
    return "%040x" % n


@pytest.fixture
def log_path(tmp_path):
    return str(tmp_path / "tracker.jsonl")


@pytest.fixture
def app(log_path):
    logger = EventLogger(log_path, "tracker")
    application = create_app(logger=logger, rng=random.Random(1))
    yield application
    logger.close()


@pytest.fixture
def client(app):
    return app.test_client()


def announce(client, peer, ip="10.0.1.101", info_hash=IH, **overrides):
    params = {"info_hash": info_hash, "peer_id": pid(peer), "port": "6881",
              "uploaded": "0", "downloaded": "0", "left": "100", "event": "started"}
    params.update(overrides)
    params = {k: v for k, v in params.items() if v is not None}
    return client.get("/announce", query_string=params, environ_base={"REMOTE_ADDR": ip})


def scrape(client, info_hash=IH):
    return client.get("/scrape", query_string={"info_hash": info_hash})


def state(app):
    return app.config["TRACKER"]


def test_started_registers_peer_with_socket_ip(client, app):
    res = announce(client, 1, ip="10.0.2.101", port="7000", left="52428800")
    assert res.status_code == 200
    body = res.get_json()
    assert body == {"interval": 10, "peers": [], "complete": 0, "incomplete": 1}
    peer = state(app).snapshot()["swarms"][IH]["peers"][pid(1)]
    assert peer["ip"] == "10.0.2.101" and peer["port"] == 7000 and peer["left"] == 52428800


def test_requester_excluded_and_others_returned(client):
    for n in range(1, 4):
        announce(client, n, ip="10.0.1.%d" % (100 + n), port=str(6000 + n))
    body = announce(client, 2, ip="10.0.1.102", port="6002", event="").get_json()
    got = sorted((p["peer_id"], p["ip"], p["port"]) for p in body["peers"])
    assert got == [(pid(1), "10.0.1.101", 6001), (pid(3), "10.0.1.103", 6003)]


def test_peer_list_capped_at_30_and_random(client):
    for n in range(50):
        announce(client, n, ip="10.0.%d.%d" % (n // 200, n % 200 + 1))
    first = announce(client, 0, ip="10.0.0.1", event="").get_json()["peers"]
    second = announce(client, 0, ip="10.0.0.1", event="").get_json()["peers"]
    assert len(first) == 30 and len(second) == 30
    assert pid(0) not in {p["peer_id"] for p in first}
    assert len({p["peer_id"] for p in first}) == 30
    assert first != second  # random sample, not a fixed prefix


def test_sample_is_deterministic_for_same_seed(log_path):
    def run():
        client = create_app(rng=random.Random(7)).test_client()
        for n in range(40):
            announce(client, n, ip="10.0.0.%d" % (n + 1))
        return announce(client, 0, ip="10.0.0.1", event="").get_json()["peers"]
    assert run() == run()


def test_periodic_announce_updates_counters(client, app):
    announce(client, 1)
    announce(client, 1, event="", uploaded="10", downloaded="20", left="80")
    peer = state(app).snapshot()["swarms"][IH]["peers"][pid(1)]
    assert (peer["uploaded"], peer["downloaded"], peer["left"]) == (10, 20, 80)
    announce(client, 1, event=None, left="70")  # missing event means periodic
    assert state(app).snapshot()["swarms"][IH]["peers"][pid(1)]["left"] == 70


def test_completed_counts_once_per_peer(client):
    announce(client, 1)
    announce(client, 2)
    for _ in range(3):
        assert announce(client, 1, event="completed", left="0").status_code == 200
    assert scrape(client).get_json() == {"complete": 1, "incomplete": 1, "downloaded": 1}
    announce(client, 1, event="stopped", left="0")
    announce(client, 1, event="completed", left="0")  # re-registers, still counted once
    assert scrape(client).get_json()["downloaded"] == 1
    announce(client, 2, event="completed", left="0")
    assert scrape(client).get_json() == {"complete": 2, "incomplete": 0, "downloaded": 2}


def test_stopped_removes_peer(client, app):
    announce(client, 1)
    announce(client, 2)
    res = announce(client, 1, event="stopped")
    assert res.status_code == 200 and res.get_json()["peers"] == []
    assert list(state(app).snapshot()["swarms"][IH]["peers"]) == [pid(2)]
    assert announce(client, 9, event="stopped").status_code == 200  # unknown peer is a no-op
    assert announce(client, 9, event="stopped", info_hash=IH2).status_code == 200
    assert IH2 not in state(app).snapshot()["swarms"]


def test_scrape_counts_and_unknown_hash(client):
    announce(client, 1, left="0")
    announce(client, 2, left="5")
    announce(client, 3, left="5")
    assert scrape(client).get_json() == {"complete": 1, "incomplete": 2, "downloaded": 0}
    assert scrape(client, IH2).get_json() == {"complete": 0, "incomplete": 0, "downloaded": 0}
    assert scrape(client, IH.upper()).get_json()["incomplete"] == 2


@pytest.mark.parametrize("value", [None, "", "abc", "g" * 64, "a" * 63, "a" * 65])
def test_scrape_rejects_bad_info_hash(client, value):
    query = {} if value is None else {"info_hash": value}
    res = client.get("/scrape", query_string=query)
    assert res.status_code == 400 and "error" in res.get_json()


@pytest.mark.parametrize("field, value", [
    ("info_hash", None), ("info_hash", ""), ("info_hash", "zz" * 32), ("info_hash", "ab" * 31),
    ("info_hash", "ab" * 33),
    ("peer_id", None), ("peer_id", "a" * 39), ("peer_id", "a" * 41), ("peer_id", "x" * 40),
    ("port", None), ("port", "0"), ("port", "65536"), ("port", "-1"), ("port", "80a"),
    ("port", " 80"), ("port", "+80"), ("port", "1e3"),
    ("uploaded", None), ("uploaded", "-5"), ("uploaded", "1.5"), ("uploaded", "9" * 21),
    ("downloaded", None), ("downloaded", "x"),
    ("left", None), ("left", "-1"),
    ("event", "start"), ("event", "COMPLETED"), ("event", "bogus"),
])
def test_announce_validation_errors(client, app, field, value):
    res = announce(client, 1, **{field: value})
    assert res.status_code == 400
    assert isinstance(res.get_json()["error"], str)
    assert state(app).snapshot()["swarms"] == {}


def test_info_hash_and_peer_id_case_normalised(client, app):
    announce(client, 0xABC, info_hash=IH.upper(), peer_id=pid(0xABC).upper())
    swarms = state(app).snapshot()["swarms"]
    assert list(swarms) == [IH]
    assert list(swarms[IH]["peers"]) == [pid(0xABC)]


def test_ip_query_param_is_ignored(client, app):
    params = {"info_hash": IH, "peer_id": pid(1), "port": "6881", "uploaded": "0",
              "downloaded": "0", "left": "1", "event": "started", "ip": "6.6.6.6"}
    res = client.get("/announce", query_string=params, environ_base={"REMOTE_ADDR": "10.0.3.101"})
    assert res.status_code == 200
    assert state(app).snapshot()["swarms"][IH]["peers"][pid(1)]["ip"] == "10.0.3.101"


def test_peer_cannot_be_hijacked_from_another_ip(client, app):
    announce(client, 1, ip="10.0.1.101")
    assert announce(client, 1, ip="10.0.2.101", event="").status_code == 403
    assert announce(client, 1, ip="10.0.2.101", event="stopped").status_code == 403
    assert state(app).snapshot()["swarms"][IH]["peers"][pid(1)]["ip"] == "10.0.1.101"


def test_reap_expires_old_peers_and_logs(client, app, log_path):
    announce(client, 1, ip="10.0.1.101")
    announce(client, 2, ip="10.0.1.102")
    tracker = state(app)
    now = time.time()
    assert tracker.reap(now=now + 29) == []
    tracker.announce(IH, pid(2), "10.0.1.102", 6881, 0, 0, 1, "", now=now + 20)
    expired = tracker.reap(now=now + 31)
    assert expired == [{"info_hash": IH, "peer_id": pid(1), "ip": "10.0.1.101"}]
    assert list(tracker.snapshot()["swarms"][IH]["peers"]) == [pid(2)]
    expire_events = [e for e in read_events(log_path) if e["event"] == "expire"]
    assert len(expire_events) == 1
    for key in ("ts", "event", "peer_id", "ip", "info_hash", "n_peers_returned"):
        assert key in expire_events[0]
    assert expire_events[0]["peer_id"] == pid(1)


def test_periodic_announce_after_expiry_reregisters(client, app):
    announce(client, 1, ip="10.0.1.101")
    state(app).reap(now=time.time() + 60)
    assert state(app).snapshot()["swarms"][IH]["peers"] == {}
    res = announce(client, 1, ip="10.0.1.101", event="", left="50")
    assert res.status_code == 200
    assert state(app).snapshot()["swarms"][IH]["peers"][pid(1)]["left"] == 50
    announce(client, 1, ip="10.0.1.101", event="completed", left="0")
    assert scrape(client).get_json()["downloaded"] == 1


def test_request_log_lines_have_spec_fields(client, log_path):
    announce(client, 1)
    announce(client, 2)
    announce(client, 1, port="bad")
    scrape(client)
    client.get("/nope")
    events = [e for e in read_events(log_path) if e["event"] == "request"]
    assert len(events) == 5
    for e in events:
        for key in ("ts", "event", "peer_id", "ip", "info_hash", "n_peers_returned",
                    "path", "announce_event", "status"):
            assert key in e
    ok = events[1]
    assert (ok["path"], ok["status"], ok["peer_id"], ok["ip"], ok["info_hash"],
            ok["n_peers_returned"], ok["announce_event"]) == (
        "/announce", 200, pid(2), "10.0.1.101", IH, 1, "started")
    assert events[2]["status"] == 400 and events[2]["n_peers_returned"] is None
    assert events[3]["path"] == "/scrape" and events[3]["info_hash"] == IH
    assert events[4]["status"] == 404


def test_log_truncates_hostile_raw_values(client, log_path):
    announce(client, 1, peer_id="x" * 5000)
    (event,) = [e for e in read_events(log_path) if e["event"] == "request"]
    assert len(event["peer_id"]) <= 80


def test_debug_state_is_json_with_full_table(client):
    announce(client, 1, ip="10.0.1.101")
    announce(client, 2, ip="10.0.1.102", event="completed", left="0")
    body = client.get("/debug/state").get_json()
    assert body["interval"] == 10 and body["expiry_s"] == 30
    swarm = body["swarms"][IH]
    assert set(swarm["peers"]) == {pid(1), pid(2)}
    assert set(swarm["peers"][pid(1)]) == {"ip", "port", "left", "uploaded", "downloaded", "last_seen"}
    assert (swarm["complete"], swarm["incomplete"], swarm["downloaded"]) == (1, 1, 1)


def test_unknown_path_and_method_return_json_errors(client):
    assert client.get("/missing").status_code == 404
    res = client.post("/announce")
    assert res.status_code == 405 and "error" in res.get_json()


def test_swarm_peer_cap():
    client = create_app(max_peers_per_swarm=3).test_client()
    for n in range(3):
        assert announce(client, n, ip="10.0.0.%d" % (n + 1)).status_code == 200
    res = announce(client, 3, ip="10.0.0.4")
    assert res.status_code == 503 and "error" in res.get_json()
    assert announce(client, 0, ip="10.0.0.1", event="").status_code == 200  # existing still ok


def test_swarm_count_cap_evicts_only_empty_swarms():
    client = create_app(max_swarms=2).test_client()
    assert announce(client, 1, info_hash="01" * 32).status_code == 200
    assert announce(client, 1, info_hash="02" * 32).status_code == 200
    assert announce(client, 1, info_hash="03" * 32).status_code == 503
    announce(client, 1, info_hash="01" * 32, event="stopped")
    assert announce(client, 1, info_hash="03" * 32).status_code == 200


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_main_serves_reaps_and_logs_start_exit(repo_root, tmp_path):
    port = _free_port()
    log = str(tmp_path / "t.jsonl")
    proc = subprocess.Popen(
        [sys.executable, "-m", "tracker.tracker", "--host", "127.0.0.1", "--port", str(port),
         "--log", log, "--expiry", "0.5", "--reap-every", "0.2", "--rng-seed", "3"],
        cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        url = "http://127.0.0.1:%d/announce?info_hash=%s&peer_id=%s&port=6881&uploaded=0" \
              "&downloaded=0&left=1&event=started" % (port, IH, pid(1))
        body = None
        deadline = time.time() + 10
        while body is None and time.time() < deadline:
            try:
                body = json.loads(urllib.request.urlopen(url, timeout=2).read())
            except OSError:
                time.sleep(0.1)
        assert body == {"interval": 10, "peers": [], "complete": 0, "incomplete": 1}
        deadline = time.time() + 10
        while time.time() < deadline:
            if any(e["event"] == "expire" for e in read_events(log)):
                break
            time.sleep(0.1)
        else:
            pytest.fail("reaper thread never expired the peer")
    finally:
        proc.terminate()
        _, stderr = proc.communicate(timeout=10)
    events = read_events(log)
    assert events[0]["event"] == "start" and events[0]["role"] == "tracker"
    assert events[0]["port"] == port and events[0]["rng_seed"] == 3
    assert events[-1]["event"] == "exit" and events[-1]["reason"] == "signal"
    assert b"Traceback" not in stderr
    assert proc.returncode == 0
