"""Create, load and verify file manifests (spec Section 5).

The file is always streamed one piece at a time, so memory use is bounded by
the piece size no matter how large the file is.

CLI:
    python3 -m common.manifest create <file> -o <manifest> [--piece-size N] [--name NAME]
    python3 -m common.manifest verify <file> <manifest>
Exit codes: 0 ok, 1 verification mismatch, 2 bad usage / unreadable or invalid input.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from typing import List, Optional, Tuple

from common.protocol import MAX_FRAME_LEN

DEFAULT_PIECE_SIZE = 262144
# A whole piece must fit in one PIECE frame (type byte + 4-byte index + data).
# The cap also bounds memory when hashing a piece from an untrusted manifest.
MAX_PIECE_SIZE = MAX_FRAME_LEN - 5

_FIELDS = ("name", "size", "piece_size", "num_pieces", "piece_hashes", "file_sha256", "info_hash")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


def _num_pieces(size: int, piece_size: int) -> int:
    return (size + piece_size - 1) // piece_size


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def compute_info_hash(manifest: dict) -> str:
    """Hex SHA-256 of the canonical JSON of the manifest without its info_hash."""
    body = {k: v for k, v in manifest.items() if k != "info_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def info_hash_bytes(manifest: dict) -> bytes:
    """The 32 raw info_hash bytes used on the wire, recomputed from the content."""
    return bytes.fromhex(compute_info_hash(manifest))


def create_manifest(file_path: str, piece_size: int = DEFAULT_PIECE_SIZE,
                    name: Optional[str] = None) -> dict:
    """Hash file_path piece by piece and return the full manifest dict."""
    _check_piece_size(piece_size)
    name = name if name is not None else os.path.basename(file_path)
    _check_name(name)
    piece_hashes = []  # type: List[str]
    whole = hashlib.sha256()
    size = 0
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(piece_size)
            if not chunk:
                break
            piece_hashes.append(hashlib.sha256(chunk).hexdigest())
            whole.update(chunk)
            size += len(chunk)
    manifest = {
        "name": name,
        "size": size,
        "piece_size": piece_size,
        "num_pieces": len(piece_hashes),
        "piece_hashes": piece_hashes,
        "file_sha256": whole.hexdigest(),
    }
    manifest["info_hash"] = compute_info_hash(manifest)
    return manifest


def _check_piece_size(piece_size) -> None:
    if not _is_int(piece_size) or not 0 < piece_size <= MAX_PIECE_SIZE:
        raise ValueError("piece_size must be an integer in 1..%d, got %r"
                         % (MAX_PIECE_SIZE, piece_size))


def _check_name(name) -> None:
    """The name becomes a filename on peers, so it must be a plain basename."""
    if (not isinstance(name, str) or name in ("", ".", "..")
            or "/" in name or "\\" in name or "\x00" in name):
        raise ValueError("manifest name must be a plain file name, got %r" % (name,))


def validate_manifest(manifest) -> None:
    """Raise ValueError unless manifest is well formed and its info_hash matches."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    missing = [k for k in _FIELDS if k not in manifest]
    extra = [k for k in manifest if k not in _FIELDS]
    if missing or extra:
        raise ValueError("manifest fields wrong: missing %s, unexpected %s" % (missing, extra))
    _check_name(manifest["name"])
    size, piece_size, num_pieces = manifest["size"], manifest["piece_size"], manifest["num_pieces"]
    if not _is_int(size) or size < 0:
        raise ValueError("size must be a non-negative integer")
    _check_piece_size(piece_size)
    if not _is_int(num_pieces) or num_pieces != _num_pieces(size, piece_size):
        raise ValueError("num_pieces does not match size and piece_size")
    hashes = manifest["piece_hashes"]
    if not isinstance(hashes, list) or len(hashes) != num_pieces:
        raise ValueError("piece_hashes must be a list of num_pieces entries")
    for value in hashes + [manifest["file_sha256"], manifest["info_hash"]]:
        if not isinstance(value, str) or not _HEX64.match(value):
            raise ValueError("hash values must be 64 lowercase hex characters")
    if manifest["info_hash"] != compute_info_hash(manifest):
        raise ValueError("info_hash does not match manifest content (tampered or corrupt)")


def save_manifest(manifest: dict, path: str) -> None:
    """Validate and write the manifest atomically, creating parent directories."""
    validate_manifest(manifest)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def load_manifest(path: str) -> dict:
    """Read and validate a manifest; ValueError if malformed or tampered."""
    with open(path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    validate_manifest(manifest)
    return manifest


def _check_index(manifest: dict, index: int) -> None:
    if not 0 <= index < manifest["num_pieces"]:
        raise IndexError("piece index %r out of range 0..%d" % (index, manifest["num_pieces"] - 1))


def piece_length(manifest: dict, index: int) -> int:
    """Length of piece index; the last piece may be short."""
    _check_index(manifest, index)
    return min(manifest["piece_size"], manifest["size"] - index * manifest["piece_size"])


def piece_offset(manifest: dict, index: int) -> int:
    """Byte offset of piece index within the file."""
    _check_index(manifest, index)
    return index * manifest["piece_size"]


def verify_file(file_path: str, manifest: dict) -> Tuple[bool, List[int]]:
    """Check every piece hash, the whole-file hash and the size.

    Returns (ok, bad_piece_indices). ok is True only if all three match.
    """
    bad = []  # type: List[int]
    whole = hashlib.sha256()
    with open(file_path, "rb") as f:
        actual_size = os.fstat(f.fileno()).st_size
        for index, expected in enumerate(manifest["piece_hashes"]):
            data = f.read(piece_length(manifest, index))
            whole.update(data)
            if hashlib.sha256(data).hexdigest() != expected:
                bad.append(index)
    ok = (not bad and actual_size == manifest["size"]
          and whole.hexdigest() == manifest["file_sha256"])
    return ok, bad


def _cmd_create(args) -> int:
    manifest = create_manifest(args.file, piece_size=args.piece_size, name=args.name)
    save_manifest(manifest, args.output)
    print("wrote %s: name=%s size=%d pieces=%d info_hash=%s"
          % (args.output, manifest["name"], manifest["size"],
             manifest["num_pieces"], manifest["info_hash"]))
    return 0


def _cmd_verify(args) -> int:
    manifest = load_manifest(args.manifest)
    ok, bad = verify_file(args.file, manifest)
    if ok:
        print("OK %s matches %s (%d pieces)" % (args.file, args.manifest, manifest["num_pieces"]))
        return 0
    if bad:
        print("MISMATCH %s: %d bad pieces: %s" % (args.file, len(bad), bad))
    else:
        print("MISMATCH %s: pieces match but size or file_sha256 differs" % args.file)
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m common.manifest", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command")
    sub.required = True
    create = sub.add_parser("create", help="hash a file and write its manifest")
    create.add_argument("file")
    create.add_argument("-o", "--output", required=True, help="manifest path to write")
    create.add_argument("--piece-size", type=int, default=DEFAULT_PIECE_SIZE)
    create.add_argument("--name", default=None, help="name stored in the manifest (default: basename)")
    create.set_defaults(func=_cmd_create)
    verify = sub.add_parser("verify", help="check a file against a manifest")
    verify.add_argument("file")
    verify.add_argument("manifest")
    verify.set_defaults(func=_cmd_verify)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
