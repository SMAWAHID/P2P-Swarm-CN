"""Client-server baseline: HTTP server for one file (spec Section 9.1).

    python3 -m baseline.cs_server --host 0.0.0.0 --port 8080 --file data/file50.bin --log seed.jsonl

Only GET /<basename of --file> is served; every other path is 404, so no path
from the request ever reaches the filesystem. The body is streamed in 64 KiB
reads and request_end logs the bytes actually handed to the socket.
"""
import argparse
import os
import signal
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Optional
from urllib.parse import unquote, urlsplit

from common.logutil import EventLogger

CHUNK = 64 * 1024
CLIENT_TIMEOUT_S = 60
DEFAULT_MAX_CLIENTS = 64
_DISCONNECT_ERRORS = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout)


class FileServer(ThreadingHTTPServer):
    """Threaded HTTP server carrying the file path, logger and upload total."""

    daemon_threads = True

    def __init__(self, address, file_path: str, logger: EventLogger,
                 max_clients: int = DEFAULT_MAX_CLIENTS):
        self.file_path = file_path
        self.url_path = "/" + os.path.basename(file_path)
        self.logger = logger
        self.uploaded = 0
        self._count_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(max_clients)
        super().__init__(address, FileHandler)

    def process_request(self, request, client_address):
        """Refuse (close) connections beyond max_clients instead of spawning more threads."""
        if not self._slots.acquire(blocking=False):
            self.logger.log("refused", ip=client_address[0], reason="max clients")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def add_uploaded(self, n: int) -> None:
        with self._count_lock:
            self.uploaded += n

    def handle_error(self, request, client_address):
        """Log errors outside do_GET (e.g. a client gone before a 404) without a traceback."""
        exc = sys.exc_info()[1]
        self.logger.log("server_error", ip=client_address[0], error=repr(exc))


class FileHandler(BaseHTTPRequestHandler):
    """Serves the single file; everything else is 404."""

    protocol_version = "HTTP/1.1"
    timeout = CLIENT_TIMEOUT_S  # a stalled client cannot hold a thread forever

    def log_message(self, format, *args):
        """Silence the default stderr access log; request_start/end go to the JSON log."""

    def do_GET(self):
        server = self.server
        path = unquote(urlsplit(self.path).path)
        if path != server.url_path:
            self.send_error(404, "Not Found")
            return
        ip = self.client_address[0]
        server.logger.log("request_start", ip=ip, path=path)
        sent, ok = 0, False
        try:
            with open(server.file_path, "rb") as f:
                size = os.fstat(f.fileno()).st_size
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.end_headers()
                while True:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    sent += len(chunk)
            ok = sent == size
        except _DISCONNECT_ERRORS:
            self.close_connection = True
        except OSError as exc:
            self.close_connection = True
            server.logger.log("server_error", ip=ip, path=path, error=str(exc))
        finally:
            server.add_uploaded(sent)
            server.logger.log("request_end", ip=ip, path=path, bytes=sent, ok=ok)


def _raise_exit(signum, frame):
    raise SystemExit(0)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m baseline.cs_server",
                                     description="client-server baseline file server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080, help="0 picks a free port (logged in start)")
    parser.add_argument("--file", default="data/file50.bin")
    parser.add_argument("--log", default=None, help="JSON-lines log path (default stdout)")
    parser.add_argument("--name", default="seed")
    parser.add_argument("--max-clients", type=int, default=DEFAULT_MAX_CLIENTS,
                        help="concurrent connections served; extra ones are closed")
    args = parser.parse_args(argv)

    if args.max_clients < 1:
        print("error: --max-clients must be at least 1", file=sys.stderr)
        return 2
    if not os.path.isfile(args.file):
        print("error: not a file: %s" % args.file, file=sys.stderr)
        return 2
    logger = EventLogger(args.log, args.name)
    try:
        server = FileServer((args.host, args.port), args.file, logger, args.max_clients)
    except OSError as exc:
        logger.log("exit", reason="error: %s" % exc, uploaded=0, downloaded=0)
        logger.close()
        print("error: %s" % exc, file=sys.stderr)
        return 1
    signal.signal(signal.SIGTERM, _raise_exit)
    host, port = server.server_address[:2]
    logger.log("start", role="cs_server", ip=host, port=port, rng_seed=None,
               file=os.path.basename(args.file), size=os.path.getsize(args.file),
               url_path=server.url_path)
    reason = "shutdown"
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        reason = "signal"
    finally:
        server.server_close()
        logger.log("exit", reason=reason, uploaded=server.uploaded, downloaded=0)
        logger.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
