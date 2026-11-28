"""Unit tests for common/manifest.py, its CLI and scripts/make_testfile.sh."""
import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest

from common import manifest as m


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def flip_byte(path, offset):
    with open(path, "r+b") as f:
        f.seek(offset)
        byte = f.read(1)
        f.seek(offset)
        f.write(bytes([byte[0] ^ 0xFF]))


def test_exact_multiple_of_piece_size(make_file):
    path = make_file(4 * 1024)
    man = m.create_manifest(path, piece_size=1024)
    data = read_bytes(path)
    assert man["name"] == "data.bin"
    assert man["size"] == 4096
    assert man["num_pieces"] == 4
    assert man["piece_hashes"] == [sha(data[i:i + 1024]) for i in range(0, 4096, 1024)]
    assert man["file_sha256"] == sha(data)
    assert [m.piece_length(man, i) for i in range(4)] == [1024] * 4
    assert [m.piece_offset(man, i) for i in range(4)] == [0, 1024, 2048, 3072]


def test_short_last_piece(make_file):
    path = make_file(4 * 1024 + 100)
    man = m.create_manifest(path, piece_size=1024)
    data = read_bytes(path)
    assert man["num_pieces"] == 5
    assert m.piece_length(man, 4) == 100
    assert m.piece_offset(man, 4) == 4096
    assert man["piece_hashes"][4] == sha(data[4096:])


def test_default_piece_size(make_file):
    man = m.create_manifest(make_file(m.DEFAULT_PIECE_SIZE * 2 + 1))
    assert m.DEFAULT_PIECE_SIZE == 262144
    assert man["piece_size"] == 262144
    assert man["num_pieces"] == 3
    assert m.piece_length(man, 2) == 1


def test_single_byte_file(make_file):
    man = m.create_manifest(make_file(1), piece_size=1024)
    assert man["num_pieces"] == 1
    assert m.piece_length(man, 0) == 1


def test_empty_file(make_file):
    path = make_file(0)
    man = m.create_manifest(path)
    assert man["size"] == 0
    assert man["num_pieces"] == 0
    assert man["piece_hashes"] == []
    assert man["file_sha256"] == sha(b"")
    with pytest.raises(IndexError):
        m.piece_length(man, 0)
    assert m.verify_file(path, man) == (True, [])


def test_piece_index_out_of_range(make_file):
    man = m.create_manifest(make_file(3000), piece_size=1024)
    for bad in (-1, 3):
        with pytest.raises(IndexError):
            m.piece_length(man, bad)
        with pytest.raises(IndexError):
            m.piece_offset(man, bad)


def test_info_hash_canonical_form(make_file):
    man = m.create_manifest(make_file(5000), piece_size=1024, name="x.bin")
    body = dict(man)
    del body["info_hash"]
    expected = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert man["info_hash"] == expected
    assert m.compute_info_hash(man) == expected
    assert m.info_hash_bytes(man) == bytes.fromhex(expected)
    assert len(m.info_hash_bytes(man)) == 32


def test_info_hash_changes_with_name(make_file):
    path = make_file(5000)
    assert m.create_manifest(path, name="a")["info_hash"] != m.create_manifest(path, name="b")["info_hash"]


def test_create_streams_file_in_piece_sized_reads(make_file, monkeypatch):
    path = make_file(10 * 1024 + 7)
    sizes = []
    real_open = open

    class Recorder(object):
        def __init__(self, f):
            self._f = f

        def read(self, n=-1):
            sizes.append(n)
            return self._f.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._f.close()

    monkeypatch.setattr(m, "open", lambda *a, **k: Recorder(real_open(*a, **k)), raising=False)
    m.create_manifest(path, piece_size=1024)
    assert sizes and all(0 < n <= 1024 for n in sizes)


def test_save_load_round_trip(make_file, tmp_path):
    man = m.create_manifest(make_file(3000), piece_size=1024)
    out = str(tmp_path / "sub" / "dir" / "man.json")
    m.save_manifest(man, out)
    assert m.load_manifest(out) == man
    assert not os.path.exists(out + ".tmp")


def _tampered(tmp_path, man, mutate):
    data = json.loads(json.dumps(man))
    mutate(data)
    path = str(tmp_path / "tampered.json")
    with open(path, "w") as f:
        json.dump(data, f)
    return path


@pytest.mark.parametrize("mutate", [
    lambda d: d["piece_hashes"].__setitem__(0, "0" * 64),
    lambda d: d.__setitem__("size", d["size"] + 1),
    lambda d: d.__setitem__("name", "other.bin"),
    lambda d: d.__setitem__("file_sha256", "f" * 64),
    lambda d: d.__setitem__("info_hash", "0" * 64),
])
def test_load_detects_tampering(make_file, tmp_path, mutate):
    man = m.create_manifest(make_file(3000), piece_size=1024)
    with pytest.raises(ValueError):
        m.load_manifest(_tampered(tmp_path, man, mutate))


def _rehashed(mutate):
    """Mutate, then fix up info_hash so only structural validation can catch it."""
    def apply(d):
        mutate(d)
        d["info_hash"] = m.compute_info_hash(d)
    return apply


@pytest.mark.parametrize("mutate", [
    _rehashed(lambda d: d.pop("file_sha256")),
    _rehashed(lambda d: d.__setitem__("extra", 1)),
    _rehashed(lambda d: d.__setitem__("num_pieces", 4)),
    _rehashed(lambda d: d.__setitem__("piece_size", 0)),
    _rehashed(lambda d: d.update(piece_size=1 << 32, num_pieces=1,  # unbounded piece read
                                 piece_hashes=d["piece_hashes"][:1])),
    _rehashed(lambda d: d.__setitem__("size", True)),
    _rehashed(lambda d: d["piece_hashes"].pop()),
    _rehashed(lambda d: d["piece_hashes"].__setitem__(0, "A" * 64)),
    _rehashed(lambda d: d.__setitem__("name", "../escape.bin")),
    _rehashed(lambda d: d.__setitem__("name", "dir\\x.bin")),
    _rehashed(lambda d: d.__setitem__("name", "")),
])
def test_load_rejects_malformed(make_file, tmp_path, mutate):
    man = m.create_manifest(make_file(3000), piece_size=1024)
    with pytest.raises(ValueError):
        m.load_manifest(_tampered(tmp_path, man, mutate))


def test_load_rejects_non_object_and_bad_json(tmp_path):
    path = str(tmp_path / "bad.json")
    for text in ("[1, 2]", "{not json"):
        with open(path, "w") as f:
            f.write(text)
        with pytest.raises(ValueError):
            m.load_manifest(path)


def test_create_rejects_bad_arguments(make_file):
    path = make_file(10)
    for size in (0, -1, 1.5, m.MAX_PIECE_SIZE + 1):
        with pytest.raises(ValueError):
            m.create_manifest(path, piece_size=size)
    assert m.create_manifest(path, piece_size=m.MAX_PIECE_SIZE)["num_pieces"] == 1
    with pytest.raises(ValueError):
        m.create_manifest(path, name="a/b")


def test_verify_ok_and_flipped_byte_names_piece(make_file):
    path = make_file(5 * 1024 + 10)
    man = m.create_manifest(path, piece_size=1024)
    assert m.verify_file(path, man) == (True, [])
    flip_byte(path, 3 * 1024 + 17)
    assert m.verify_file(path, man) == (False, [3])
    flip_byte(path, 5 * 1024 + 9)
    assert m.verify_file(path, man) == (False, [3, 5])


def test_verify_truncated_and_extended(make_file):
    path = make_file(3 * 1024)
    man = m.create_manifest(path, piece_size=1024)
    original = read_bytes(path)
    with open(path, "wb") as f:
        f.write(original[:2500])
    assert m.verify_file(path, man) == (False, [2])
    with open(path, "wb") as f:
        f.write(original + b"\x00")
    assert m.verify_file(path, man) == (False, [])


def run_cli(repo_root, *args):
    return subprocess.run([sys.executable, "-m", "common.manifest"] + list(args),
                          cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True)


def test_cli_create_and_verify_exit_codes(repo_root, make_file, tmp_path):
    path = make_file(3 * 1024 + 5)
    out = str(tmp_path / "out.manifest.json")
    res = run_cli(repo_root, "create", path, "-o", out, "--piece-size", "1024")
    assert res.returncode == 0, res.stderr
    assert "pieces=4" in res.stdout
    assert m.load_manifest(out)["num_pieces"] == 4

    res = run_cli(repo_root, "verify", path, out)
    assert res.returncode == 0, res.stderr
    assert res.stdout.startswith("OK")

    flip_byte(path, 2 * 1024)
    res = run_cli(repo_root, "verify", path, out)
    assert res.returncode == 1
    assert "[2]" in res.stdout


def test_cli_error_exit_codes(repo_root, make_file, tmp_path):
    path = make_file(100)
    out = str(tmp_path / "m.json")
    assert run_cli(repo_root, "create", str(tmp_path / "missing.bin"), "-o", out).returncode == 2
    assert run_cli(repo_root, "create", path).returncode == 2  # -o is required
    assert run_cli(repo_root).returncode == 2
    assert run_cli(repo_root, "create", path, "-o", out).returncode == 0
    with open(out) as f:
        data = json.load(f)
    data["size"] = 99
    with open(out, "w") as f:
        json.dump(data, f)
    res = run_cli(repo_root, "verify", path, out)
    assert res.returncode == 2
    assert "info_hash" in res.stderr


needs_shell = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("openssl") is None or sys.platform == "win32",
    reason="make_testfile.sh needs bash and openssl on Linux")


def run_script(repo_root, *args):
    return subprocess.run(["bash", os.path.join(repo_root, "scripts", "make_testfile.sh")] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


@needs_shell
def test_make_testfile_is_deterministic(repo_root, tmp_path):
    size = 1 << 20
    a, b = str(tmp_path / "a.bin"), str(tmp_path / "b.bin")
    res_a, res_b = run_script(repo_root, str(size), a), run_script(repo_root, str(size), b)
    assert res_a.returncode == 0, res_a.stderr
    assert res_b.returncode == 0, res_b.stderr
    data = read_bytes(a)
    assert len(data) == size
    assert data == read_bytes(b)
    assert data != b"\x00" * size
    assert res_a.stdout.split()[0] == sha(data)


@needs_shell
def test_make_testfile_idempotent_and_force(repo_root, tmp_path):
    out = str(tmp_path / "f.bin")
    assert run_script(repo_root, "1000003", out).returncode == 0
    assert os.path.getsize(out) == 1000003
    original = read_bytes(out)

    with open(out, "r+b") as f:  # same size, different content: kept without --force
        f.write(b"\x00")
    res = run_script(repo_root, "1000003", out)
    assert res.returncode == 0
    assert "keeping" in res.stderr
    assert read_bytes(out) != original

    res = run_script(repo_root, "--force", "1000003", out)
    assert res.returncode == 0
    assert read_bytes(out) == original
    assert res.stdout.split()[0] == sha(original)


@needs_shell
def test_make_testfile_rejects_bad_size(repo_root, tmp_path):
    assert run_script(repo_root, "12x", str(tmp_path / "x.bin")).returncode == 2
    assert not os.path.exists(str(tmp_path / "x.bin"))
    assert run_script(repo_root, "10", str(tmp_path)).returncode == 2
    assert os.listdir(str(tmp_path)) == []
