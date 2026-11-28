"""Client-server baseline downloader (spec Section 9.2).

    python3 -m baseline.cs_client --url http://10.0.1.20:8080/file50.bin \
        --manifest data/file50.manifest.json --out /tmp/p2p/p1/file50.bin \
        --log results/.../p1.jsonl --name p1

Streams the body in 64 KiB reads straight to --out while hashing every piece
and the whole file on the fly, so verification costs no second pass. Exit code
0 when size and file_sha256 match the manifest, 1 otherwise, 2 for bad usage.
"""
import argparse
import hashlib
import http.client
import os
import socket
import sys
import time
import urllib.request
from typing import List, Optional
from urllib.parse import urlsplit

from common.logutil import EventLogger
from common.manifest import load_manifest, piece_length

CHUNK = 64 * 1024
PROGRESS_EVERY = 1 << 20


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would fetch from a host other than from_ip; treat it as an error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# No proxies: urllib would otherwise honour http_proxy from the environment and
# route the baseline through a proxy, silently skewing the measurement.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


class StreamVerifier(object):
    """Checks piece hashes and the whole-file hash as bytes arrive in any chunking."""

    def __init__(self, manifest: dict):
        self.manifest = manifest
        self.total = 0
        self.bad = []  # type: List[int]
        self._whole = hashlib.sha256()
        self._index = 0
        self._piece = hashlib.sha256()
        self._fill = 0

    def feed(self, data: bytes) -> None:
        self._whole.update(data)
        self.total += len(data)
        view = memoryview(data)
        num_pieces = self.manifest["num_pieces"]
        while len(view) and self._index < num_pieces:
            plen = piece_length(self.manifest, self._index)
            take = view[:plen - self._fill]
            self._piece.update(take)
            self._fill += len(take)
            view = view[len(take):]
            if self._fill == plen:
                if self._piece.hexdigest() != self.manifest["piece_hashes"][self._index]:
                    self.bad.append(self._index)
                self._index += 1
                self._piece = hashlib.sha256()
                self._fill = 0

    def result(self):
        """(ok, bad_pieces, sha256_hex); pieces never fully received count as bad."""
        bad = self.bad + list(range(self._index, self.manifest["num_pieces"]))
        digest = self._whole.hexdigest()
        ok = (not bad and self.total == self.manifest["size"]
              and digest == self.manifest["file_sha256"])
        return ok, bad, digest


def download(url: str, manifest: dict, out: str, timeout: float, logger: EventLogger) -> dict:
    """Fetch url into out; return {ok, bad_pieces, sha256, total_bytes, error}."""
    verifier = StreamVerifier(manifest)
    error = None
    next_progress = PROGRESS_EVERY
    try:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with _OPENER.open(url, timeout=timeout) as resp, open(out, "wb") as f:
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                f.write(chunk)
                verifier.feed(chunk)
                while verifier.total >= next_progress:
                    logger.log("progress", bytes=verifier.total)
                    next_progress += PROGRESS_EVERY
                if verifier.total > manifest["size"]:
                    error = "server sent more than the manifest size"
                    break
    except (OSError, http.client.HTTPException) as exc:
        error = "%s: %s" % (type(exc).__name__, exc)
    ok, bad, digest = verifier.result()
    return {"ok": ok and error is None, "bad_pieces": bad, "sha256": digest,
            "total_bytes": verifier.total, "error": error}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m baseline.cs_client",
                                     description="client-server baseline downloader")
    parser.add_argument("--url", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--out", required=True, help="output file path")
    parser.add_argument("--log", default=None, help="JSON-lines log path (default stdout)")
    parser.add_argument("--name", default="cs_client")
    parser.add_argument("--timeout", type=float, default=30, help="socket timeout in seconds")
    args = parser.parse_args(argv)

    parts = urlsplit(args.url)
    if parts.scheme != "http" or not parts.hostname:
        print("error: --url must be http://host[:port]/path", file=sys.stderr)
        return 2
    try:
        manifest = load_manifest(args.manifest)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    logger = EventLogger(args.log, args.name)
    try:
        from_ip = socket.gethostbyname(parts.hostname)
    except OSError:
        from_ip = parts.hostname
    start = logger.log("start", role="cs_client", ip=None, port=None, rng_seed=None,
                       url=args.url, from_ip=from_ip)
    result = download(args.url, manifest, args.out, args.timeout, logger)
    fields = {"elapsed_s": time.time() - start["ts"], "ok": result["ok"],
              "bytes_by_source_ip": {from_ip: result["total_bytes"]},
              "total_bytes": result["total_bytes"], "from_ip": from_ip,
              "bad_pieces": result["bad_pieces"], "sha256": result["sha256"]}
    if result["error"] is not None:
        fields["error"] = result["error"]
    logger.log("complete", **fields)
    logger.log("exit", reason="complete" if result["ok"] else "failed",
               uploaded=0, downloaded=result["total_bytes"])
    logger.close()
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
