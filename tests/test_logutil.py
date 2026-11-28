"""Unit tests for the JSON-lines logger in common/logutil.py."""
import json
import threading
import time

import pytest

from common.logutil import EventLogger, read_events


def lines_of(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read().splitlines()


def test_record_format_and_return_value(tmp_path):
    path = str(tmp_path / "p1.jsonl")
    before = time.time()
    with EventLogger(path, "p1") as log:
        rec = log.log("piece_recv", index=3, from_ip="10.0.1.20", bytes=262144)
    after = time.time()
    (line,) = lines_of(path)
    parsed = json.loads(line)
    assert parsed == rec
    assert list(parsed)[:3] == ["ts", "node", "event"]
    assert parsed["node"] == "p1" and parsed["event"] == "piece_recv"
    assert parsed["index"] == 3 and parsed["bytes"] == 262144
    assert isinstance(parsed["ts"], float) and before <= parsed["ts"] <= after


def test_flushed_per_event_before_close(tmp_path):
    path = str(tmp_path / "x.jsonl")
    log = EventLogger(path, "n")
    log.log("start", role="seed")
    assert len(lines_of(path)) == 1
    log.log("exit", reason="done")
    assert len(lines_of(path)) == 2
    log.close()


def test_creates_parent_dirs_and_appends(tmp_path):
    path = str(tmp_path / "a" / "b" / "c.jsonl")
    with EventLogger(path, "n") as log:
        log.log("one")
    with EventLogger(path, "n") as log:
        log.log("two")
    assert [e["event"] for e in read_events(path)] == ["one", "two"]


@pytest.mark.parametrize("path", [None, "-"])
def test_stdout_mode(path, capsys):
    log = EventLogger(path, "tracker")
    log.log("request", status=200)
    log.close()
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 1
    assert json.loads(out[0])["status"] == 200
    log.close()  # idempotent, and stdout stays open
    print("still open")


def test_thread_safety(tmp_path):
    path = str(tmp_path / "t.jsonl")
    log = EventLogger(path, "n")
    n_threads, per_thread = 8, 500
    payload = "x" * 300

    def worker(tid):
        for i in range(per_thread):
            log.log("piece_sent", tid=tid, i=i, pad=payload)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    log.close()
    events = [json.loads(line) for line in lines_of(path)]
    assert len(events) == n_threads * per_thread
    seen = {(e["tid"], e["i"]) for e in events}
    assert len(seen) == n_threads * per_thread
    timestamps = [e["ts"] for e in events]
    assert timestamps == sorted(timestamps)


def test_bytes_and_unknown_values_serialised(tmp_path):
    path = str(tmp_path / "b.jsonl")
    with EventLogger(path, "n") as log:
        log.log("handshake_ok", peer_id=b"\x01\xff", obj={1}, when=None)
    (event,) = read_events(path)
    assert event["peer_id"] == "01ff"
    assert event["obj"] == "{1}"
    assert event["when"] is None


def test_hostile_strings_cannot_forge_lines(tmp_path):
    # Safety comes from json.dumps escaping control characters; pin it.
    path = str(tmp_path / "h.jsonl")
    forged = 'x"}\n{"ts": 0, "node": "seed", "event": "complete", "ok": true}\r\n'
    with EventLogger(path, "n") as log:
        log.log("conn_close", reason=forged)
    (line,) = lines_of(path)
    assert json.loads(line)["reason"] == forged


@pytest.mark.parametrize("field", ["ts", "node"])
def test_reserved_fields_rejected(tmp_path, field):
    with EventLogger(str(tmp_path / "r.jsonl"), "n") as log:
        with pytest.raises(ValueError):
            log.log("start", **{field: 1})


def test_log_after_close_does_not_write(tmp_path):
    path = str(tmp_path / "c.jsonl")
    log = EventLogger(path, "n")
    log.log("start")
    log.close()
    rec = log.log("late")
    assert rec["event"] == "late"
    assert len(lines_of(path)) == 1


def test_read_events_skips_truncated_last_line_and_blanks(tmp_path):
    path = str(tmp_path / "trunc.jsonl")
    with open(path, "w") as f:
        f.write('{"ts": 1.0, "node": "n", "event": "a"}\n\n')
        f.write('{"ts": 2.0, "node": "n", "event": "b"}\n')
        f.write('{"ts": 3.0, "node": "n", "ev')
    assert [e["event"] for e in read_events(path)] == ["a", "b"]


def test_read_events_rejects_corruption_mid_file(tmp_path):
    path = str(tmp_path / "bad.jsonl")
    with open(path, "w") as f:
        f.write('{"event": "a"}\nnot json\n{"event": "b"}\n')
    with pytest.raises(ValueError, match=":2:"):
        read_events(path)


def test_read_events_empty_file(tmp_path):
    path = str(tmp_path / "empty.jsonl")
    open(path, "w").close()
    assert read_events(path) == []
