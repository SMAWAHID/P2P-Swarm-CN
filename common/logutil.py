"""JSON-lines event logger shared by every component (spec Section 8.3).

Each event is one line: {"ts": time.time(), "node": ..., "event": ..., **fields},
written and flushed under a lock so threads never interleave partial lines.
"""
import json
import os
import sys
import threading
import time
from typing import List, Optional

_RESERVED = ("ts", "node", "event")


def _json_default(value):
    """Serialise bytes as hex and anything else unknown via str()."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value)


class EventLogger:
    """Thread-safe JSON-lines logger. path None or "-" logs to stdout."""

    def __init__(self, path: Optional[str], node: str):
        self.node = node
        self._lock = threading.Lock()
        self._closed = False
        if path is None or path == "-":
            self._stream = sys.stdout
            self._owns_stream = False
        else:
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            self._stream = open(path, "a", buffering=1, encoding="utf-8", newline="\n")
            self._owns_stream = True

    def log(self, event: str, **fields) -> dict:
        """Write one event line and return the record. No-op write after close()."""
        clash = [k for k in _RESERVED if k in fields]
        if clash:
            raise ValueError("log field names %s are reserved" % clash)
        with self._lock:
            record = {"ts": time.time(), "node": self.node, "event": event}
            record.update(fields)
            if not self._closed:
                self._stream.write(json.dumps(record, default=_json_default) + "\n")
                self._stream.flush()
        return record

    def close(self) -> None:
        """Flush and close the file (stdout is flushed, never closed). Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stream.flush()
            if self._owns_stream:
                self._stream.close()

    def __enter__(self) -> "EventLogger":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def read_events(path: str) -> List[dict]:
    """Parse a JSON-lines log, skipping blank lines and a truncated final line.

    A malformed line anywhere else raises ValueError naming the line number.
    """
    with open(path, "r", encoding="utf-8") as f:
        lines = f.read().split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    events = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except ValueError:
            if number == len(lines):
                break
            raise ValueError("%s:%d: malformed log line" % (path, number))
    return events
