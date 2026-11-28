"""End-to-end tests for baseline/cs_server.py and baseline/cs_client.py on 127.0.0.1."""
import http.client
import http.server
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

from baseline.cs_client import StreamVerifier
from common.logutil import read_events
from common.manifest import create_manifest, save_manifest

SIZE = 3 * 1024 * 1024 + 12345  # short last piece


def wait_for(predicate, timeout=10.0, what="condition"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    pytest.fail("timed out waiting for %s" % what)


def events_of(path, event):
    if not os.path.exists(path):
        return []
    return [e for e in read_events(path) if e["event"] == event]


class Server(object):
    def __init__(self, proc, log, port):
        self.proc, self.log, self.port = proc, log, port
        self.base = "http://127.0.0.1:%d" % port

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
        _, stderr = self.proc.communicate(timeout=10)
        return stderr


@pytest.fixture
def start_server(repo_root, tmp_path):
    servers = []

    def _start(file_path, *extra):
        log = str(tmp_path / ("server%d.jsonl" % len(servers)))
        proc = subprocess.Popen(
            [sys.executable, "-m", "baseline.cs_server", "--host", "127.0.0.1", "--port", "0",
             "--file", file_path, "--log", log, "--name", "seed"] + list(extra),
            cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        start = wait_for(lambda: events_of(log, "start"), what="server start")[0]
        server = Server(proc, log, start["port"])
        servers.append(server)
        return server

    yield _start
    for server in servers:
        server.stop()


@pytest.fixture
def served(make_file, tmp_path, start_server):
    path = make_file(SIZE, "file.bin")
    manifest_path = str(tmp_path / "file.manifest.json")
    save_manifest(create_manifest(path), manifest_path)
    return path, manifest_path, start_server(path)


def run_client(repo_root, url, manifest, out, log, timeout="30", env=None):
    return subprocess.run(
        [sys.executable, "-m", "baseline.cs_client", "--url", url, "--manifest", manifest,
         "--out", out, "--log", log, "--name", "p1", "--timeout", timeout],
        cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, env=env)


def hold_connection(port, path):
    """Open a GET that never reads the body, keeping one server slot busy."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.connect(("127.0.0.1", port))
    sock.sendall(("GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path).encode())
    assert sock.recv(1024).startswith(b"HTTP/1.1 200")
    return sock


def reset(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def test_download_verifies_and_logs(repo_root, tmp_path, served):
    path, manifest, server = served
    out = str(tmp_path / "dl" / "nested" / "file.bin")
    log = str(tmp_path / "p1.jsonl")
    res = run_client(repo_root, server.base + "/file.bin", manifest, out, log)
    assert res.returncode == 0, res.stderr
    assert read_bytes(out) == read_bytes(path)

    events = read_events(log)
    names = [e["event"] for e in events]
    assert names[0] == "start" and names[-2:] == ["complete", "exit"]
    assert names.count("progress") == 3
    start, complete, exit_ = events[0], events[-2], events[-1]
    assert start["role"] == "cs_client" and start["node"] == "p1"
    assert complete["ok"] is True
    assert complete["total_bytes"] == SIZE
    assert complete["bytes_by_source_ip"] == {"127.0.0.1": SIZE}
    assert complete["from_ip"] == "127.0.0.1"
    assert complete["bad_pieces"] == []
    assert 0 < complete["elapsed_s"] == pytest.approx(complete["ts"] - start["ts"], abs=0.01)
    assert exit_["downloaded"] == SIZE

    end = wait_for(lambda: events_of(server.log, "request_end"), what="request_end")[0]
    assert (end["ip"], end["path"], end["bytes"], end["ok"]) == ("127.0.0.1", "/file.bin", SIZE, True)
    assert len(events_of(server.log, "request_start")) == 1

    stderr = server.stop()
    assert b"Traceback" not in stderr and b"GET /" not in stderr  # no default access log
    server_events = read_events(server.log)
    assert server_events[0]["role"] == "cs_server" and server_events[0]["size"] == SIZE
    assert server_events[-1]["event"] == "exit" and server_events[-1]["uploaded"] == SIZE


@pytest.mark.parametrize("path", ["/", "/other.bin", "/file.bin/x", "/../file.bin",
                                  "/%2e%2e/file.bin", "/manifest.json", "/file.bin%00"])
def test_only_the_one_file_is_served(served, path):
    _, _, server = served
    with pytest.raises(urllib.error.HTTPError) as info:
        urllib.request.urlopen(server.base + path, timeout=5)
    assert info.value.code == 404
    assert events_of(server.log, "request_start") == []


def test_query_string_is_ignored(served):
    path, _, server = served
    body = urllib.request.urlopen(server.base + "/file.bin?x=1", timeout=10).read()
    assert body == read_bytes(path)


def test_manifest_of_other_file_fails(repo_root, tmp_path, make_file, served):
    _, _, server = served
    other = make_file(SIZE, "other.bin")
    wrong = str(tmp_path / "wrong.manifest.json")
    save_manifest(create_manifest(other, name="file.bin"), wrong)
    log = str(tmp_path / "p1.jsonl")
    res = run_client(repo_root, server.base + "/file.bin", wrong, str(tmp_path / "o.bin"), log)
    assert res.returncode == 1
    (complete,) = events_of(log, "complete")
    assert complete["ok"] is False
    assert complete["total_bytes"] == SIZE
    assert len(complete["bad_pieces"]) == 13
    assert events_of(log, "exit")[0]["reason"] == "failed"


def test_manifest_of_shorter_file_fails(repo_root, tmp_path, make_file, served):
    path, _, server = served
    short = make_file(1000, "short.bin")
    wrong = str(tmp_path / "short.manifest.json")
    save_manifest(create_manifest(short, name="file.bin"), wrong)
    log = str(tmp_path / "p1.jsonl")
    res = run_client(repo_root, server.base + "/file.bin", wrong, str(tmp_path / "o.bin"), log)
    assert res.returncode == 1
    (complete,) = events_of(log, "complete")
    assert complete["ok"] is False and "more than the manifest size" in complete["error"]
    assert complete["total_bytes"] < SIZE  # stopped early instead of writing it all


def test_unreachable_server_reports_failure(repo_root, tmp_path, served):
    _, manifest, _ = served
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    log = str(tmp_path / "p1.jsonl")
    res = run_client(repo_root, "http://127.0.0.1:%d/file.bin" % port, manifest,
                     str(tmp_path / "o.bin"), log, timeout="5")
    assert res.returncode == 1
    (complete,) = events_of(log, "complete")
    assert complete["ok"] is False and complete["error"]
    assert b"Traceback" not in res.stderr


def test_404_reported_as_failure(repo_root, tmp_path, served):
    _, manifest, server = served
    log = str(tmp_path / "p1.jsonl")
    res = run_client(repo_root, server.base + "/nope.bin", manifest, str(tmp_path / "o.bin"), log)
    assert res.returncode == 1
    assert "404" in events_of(log, "complete")[0]["error"]


def test_client_bad_usage_exit_codes(repo_root, tmp_path, served):
    _, manifest, server = served
    out, log = str(tmp_path / "o.bin"), str(tmp_path / "p.jsonl")
    assert run_client(repo_root, "file:///etc/passwd", manifest, out, log).returncode == 2
    assert run_client(repo_root, server.base + "/file.bin", str(tmp_path / "none.json"),
                      out, log).returncode == 2
    assert not os.path.exists(out)


def test_client_disconnect_logged_without_traceback(make_file, start_server):
    size = 32 * 1024 * 1024
    server = start_server(make_file(size, "big.bin"))
    reset(hold_connection(server.port, "/big.bin"))  # RST mid-body
    end = wait_for(lambda: events_of(server.log, "request_end"), what="request_end")[0]
    assert end["ok"] is False and end["bytes"] < size
    stderr = server.stop()
    assert b"Traceback" not in stderr


def test_max_clients_refuses_extra_connections(make_file, start_server):
    path = make_file(32 * 1024 * 1024, "big.bin")
    server = start_server(path, "--max-clients", "1")
    held = hold_connection(server.port, "/big.bin")
    with pytest.raises((OSError, http.client.HTTPException)):
        urllib.request.urlopen(server.base + "/big.bin", timeout=5).read()
    assert events_of(server.log, "refused")
    reset(held)
    wait_for(lambda: events_of(server.log, "request_end"), what="slot release")

    def fetch():
        try:
            return len(urllib.request.urlopen(server.base + "/big.bin", timeout=10).read())
        except (OSError, http.client.HTTPException):
            return 0
    assert wait_for(fetch, what="slot to free up") == 32 * 1024 * 1024
    assert b"Traceback" not in server.stop()


def test_client_ignores_proxy_environment(repo_root, tmp_path, served):
    path, manifest, server = served
    env = dict(os.environ, http_proxy="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9")
    out, log = str(tmp_path / "o.bin"), str(tmp_path / "p1.jsonl")
    res = run_client(repo_root, server.base + "/file.bin", manifest, out, log, env=env)
    assert res.returncode == 0, res.stderr
    assert read_bytes(out) == read_bytes(path)


class _Redirector(http.server.BaseHTTPRequestHandler):
    target = ""

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", self.target)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def test_client_refuses_redirects(repo_root, tmp_path, served):
    _, manifest, server = served
    handler = type("H", (_Redirector,), {"target": server.base + "/file.bin"})
    redirector = http.server.HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=redirector.serve_forever, daemon=True)
    thread.start()
    try:
        log = str(tmp_path / "p1.jsonl")
        url = "http://127.0.0.1:%d/file.bin" % redirector.server_address[1]
        res = run_client(repo_root, url, manifest, str(tmp_path / "o.bin"), log)
    finally:
        redirector.shutdown()
        redirector.server_close()
    assert res.returncode == 1
    assert "302" in events_of(log, "complete")[0]["error"]
    assert events_of(server.log, "request_start") == []


@pytest.mark.parametrize("chunk", [1, 7, 1024, 262144, 262145, 10 ** 6])
def test_stream_verifier_any_chunking(make_file, chunk):
    path = make_file(600000)
    manifest = create_manifest(path)
    data = read_bytes(path)
    verifier = StreamVerifier(manifest)
    for i in range(0, len(data), chunk):
        verifier.feed(data[i:i + chunk])
    assert verifier.result() == (True, [], manifest["file_sha256"])

    corrupt = bytearray(data)
    corrupt[300000] ^= 1
    verifier = StreamVerifier(manifest)
    for i in range(0, len(corrupt), chunk):
        verifier.feed(bytes(corrupt[i:i + chunk]))
    ok, bad, _ = verifier.result()
    assert (ok, bad) == (False, [1])


def test_stream_verifier_short_stream(make_file):
    manifest = create_manifest(make_file(600000))
    verifier = StreamVerifier(manifest)
    verifier.feed(b"\x00" * 10)
    ok, bad, _ = verifier.result()
    assert not ok and bad == [0, 1, 2]
