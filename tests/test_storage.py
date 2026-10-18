"""Unit tests for peer.storage."""
import hashlib
import os

import pytest

from common.manifest import create_manifest, piece_length, piece_offset
from peer.storage import Storage


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def test_preallocates_full_size(tmp_path, make_file):
    src = make_file(1000003)
    m = create_manifest(src, piece_size=65536)
    st = Storage.create(m, str(tmp_path / "dl"))
    try:
        assert os.path.getsize(st.path) == 1000003
        assert st.path == str(tmp_path / "dl" / os.path.basename(src))
    finally:
        st.close()


def test_recreate_discards_stale_content(tmp_path, make_file):
    src = make_file(5000)
    m = create_manifest(src, piece_size=1024)
    dl = tmp_path / "dl"
    dl.mkdir()
    (dl / m["name"]).write_bytes(b"x" * 9000)
    st = Storage.create(m, str(dl))
    st.close()
    assert _read(str(dl / m["name"])) == b"\x00" * 5000


def test_out_of_order_writes_with_short_last_piece(tmp_path, make_file):
    src = make_file(5 * 65536 + 12345)
    m = create_manifest(src, piece_size=65536)
    assert m["num_pieces"] == 6 and piece_length(m, 5) == 12345
    data = _read(src)
    st = Storage.create(m, str(tmp_path / "dl"))
    try:
        for index in [5, 2, 0, 4, 1, 3]:
            off = piece_offset(m, index)
            piece = data[off:off + piece_length(m, index)]
            assert st.piece_ok(index, piece)
            st.write_piece(index, memoryview(piece))
        assert st.file_sha256() == m["file_sha256"]
        assert st.read_piece(5) == data[5 * 65536:]
    finally:
        st.close()
    assert _read(st.path) == data


def test_piece_ok_rejects_corruption_and_wrong_length(tmp_path, make_file):
    src = make_file(3000)
    m = create_manifest(src, piece_size=1024)
    data = _read(src)
    st = Storage.create(m, str(tmp_path / "dl"))
    try:
        good = data[:1024]
        bad = bytearray(good)
        bad[10] ^= 1
        assert st.piece_ok(0, good)
        assert not st.piece_ok(0, bytes(bad))
        assert not st.piece_ok(0, good[:-1])
        with pytest.raises(ValueError):
            st.write_piece(0, good[:-1])
        with pytest.raises(IndexError):
            st.read_piece(3)
    finally:
        st.close()


def test_file_sha_of_incomplete_file_differs(tmp_path, make_file):
    src = make_file(4096)
    m = create_manifest(src, piece_size=1024)
    st = Storage.create(m, str(tmp_path / "dl"))
    try:
        assert st.file_sha256() == hashlib.sha256(b"\x00" * 4096).hexdigest()
        assert st.file_sha256() != m["file_sha256"]
    finally:
        st.close()


def test_seed_reads_pieces(make_file):
    src = make_file(2 * 1024 + 7)
    m = create_manifest(src, piece_size=1024)
    st = Storage.open_seed(m, src)
    try:
        data = _read(src)
        assert st.read_piece(0) == data[:1024]
        assert st.read_piece(2) == data[2048:]
        assert st.file_sha256() == m["file_sha256"]
        with pytest.raises(ValueError):
            st.write_piece(0, data[:1024])
    finally:
        st.close()


def test_seed_refuses_mismatching_file(tmp_path, make_file):
    src = make_file(4096)
    m = create_manifest(src, piece_size=1024)
    other = tmp_path / "other.bin"
    data = bytearray(_read(src))
    data[2000] ^= 0xFF
    other.write_bytes(bytes(data))
    with pytest.raises(ValueError):
        Storage.open_seed(m, str(other))
    truncated = tmp_path / "short.bin"
    truncated.write_bytes(bytes(data[:4000]))
    with pytest.raises(ValueError):
        Storage.open_seed(m, str(truncated))


def test_close_is_idempotent(make_file):
    src = make_file(10)
    m = create_manifest(src, piece_size=4)
    st = Storage.open_seed(m, src)
    st.close()
    st.close()
    with pytest.raises(ValueError):
        st.read_piece(0)
