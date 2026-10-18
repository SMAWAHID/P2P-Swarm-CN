"""Piece storage on disk (spec Section 8.2.8).

A leecher writes verified pieces with os.pwrite into a file preallocated to the
manifest size, so pieces can land in any order. A seed opens its source file
read-only after checking it against the manifest. Reads use os.pread, which
needs no shared file position and so is safe for concurrent uploads.
"""
import hashlib
import os
import threading
from typing import Optional

from common.manifest import piece_length, piece_offset, verify_file

_O_BINARY = getattr(os, "O_BINARY", 0)  # Windows only; 0 elsewhere
_HASH_CHUNK = 1 << 20
_HAS_PIO = hasattr(os, "pread") and hasattr(os, "pwrite")


class Storage:
    """One file holding the whole torrent, addressed by piece index."""

    def __init__(self, manifest: dict, path: str, fd: int, writable: bool):
        self.manifest = manifest
        self.path = path
        self._fd = fd  # type: Optional[int]
        self.writable = writable
        self._lock = threading.Lock()  # only used by the seek fallback

    @classmethod
    def create(cls, manifest: dict, data_dir: str) -> "Storage":
        """Leecher: (re)create data_dir/<name> preallocated to the full size."""
        os.makedirs(data_dir, exist_ok=True)
        path = os.path.join(data_dir, manifest["name"])
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC | _O_BINARY, 0o644)
        try:
            os.ftruncate(fd, manifest["size"])
        except OSError:
            os.close(fd)
            raise
        return cls(manifest, path, fd, writable=True)

    @classmethod
    def open_seed(cls, manifest: dict, file_path: str) -> "Storage":
        """Seed: open file_path read-only; ValueError unless it matches the manifest."""
        ok, bad = verify_file(file_path, manifest)
        if not ok:
            raise ValueError("refusing to seed %s: does not match manifest (%d bad pieces)"
                             % (file_path, len(bad)))
        fd = os.open(file_path, os.O_RDONLY | _O_BINARY)
        return cls(manifest, file_path, fd, writable=False)

    def _fileno(self) -> int:
        if self._fd is None:
            raise ValueError("storage is closed")
        return self._fd

    def _pread(self, length: int, offset: int) -> bytes:
        fd = self._fileno()
        if _HAS_PIO:
            data = os.pread(fd, length, offset)
            if len(data) == length:
                return data
            parts = [data]
            got = len(data)
            while got < length:
                more = os.pread(fd, length - got, offset + got)
                if not more:
                    raise OSError("short read at offset %d" % (offset + got))
                parts.append(more)
                got += len(more)
            return b"".join(parts)
        with self._lock:
            os.lseek(fd, offset, os.SEEK_SET)
            parts = []
            got = 0
            while got < length:
                more = os.read(fd, length - got)
                if not more:
                    raise OSError("short read at offset %d" % (offset + got))
                parts.append(more)
                got += len(more)
            return b"".join(parts)

    def _pwrite(self, data, offset: int) -> None:
        fd = self._fileno()
        view = memoryview(data)
        if _HAS_PIO:
            while view:
                n = os.pwrite(fd, view, offset)
                view = view[n:]
                offset += n
            return
        with self._lock:
            os.lseek(fd, offset, os.SEEK_SET)
            while view:
                n = os.write(fd, view)
                view = view[n:]

    def read_piece(self, index: int) -> bytes:
        """Bytes of piece index (IndexError if out of range)."""
        return self._pread(piece_length(self.manifest, index), piece_offset(self.manifest, index))

    def piece_ok(self, index: int, data) -> bool:
        """True if data is exactly piece index according to the manifest hash."""
        return (len(data) == piece_length(self.manifest, index)
                and hashlib.sha256(data).hexdigest() == self.manifest["piece_hashes"][index])

    def write_piece(self, index: int, data) -> None:
        """Write a verified piece at its offset (ValueError on wrong length)."""
        if not self.writable:
            raise ValueError("storage is read-only")
        if len(data) != piece_length(self.manifest, index):
            raise ValueError("piece %d must be %d bytes, got %d"
                             % (index, piece_length(self.manifest, index), len(data)))
        self._pwrite(data, piece_offset(self.manifest, index))

    def file_sha256(self) -> str:
        """Hex SHA-256 of the whole file, streamed in 1 MiB reads."""
        whole = hashlib.sha256()
        size = self.manifest["size"]
        offset = 0
        while offset < size:
            n = min(_HASH_CHUNK, size - offset)
            whole.update(self._pread(n, offset))
            offset += n
        return whole.hexdigest()

    def close(self) -> None:
        """Close the file descriptor. Idempotent."""
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
