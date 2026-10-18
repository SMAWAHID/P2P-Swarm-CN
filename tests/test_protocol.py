"""Unit tests for the peer wire codec in common/protocol.py."""
import asyncio
import os
import struct

import pytest

from common import protocol as p
from common.protocol import ProtocolError

INFO_HASH = bytes(range(32))
PEER_ID = b"-P2PCN-" + b"x" * 13


def read_from(data, chunk=None, eof=True, count=1):
    """Feed data into a fresh StreamReader (optionally in chunks) and read count messages."""
    async def run():
        reader = asyncio.StreamReader()

        async def feeder():
            step = chunk or max(len(data), 1)
            for i in range(0, len(data), step):
                reader.feed_data(data[i:i + step])
                await asyncio.sleep(0)
            if eof:
                reader.feed_eof()

        feed_task = asyncio.ensure_future(feeder())
        try:
            results = []
            for _ in range(count):
                results.append(await asyncio.wait_for(p.read_message(reader), 5))
            return results
        finally:
            feed_task.cancel()

    results = asyncio.run(run())
    return results[0] if count == 1 else results


def test_constants_match_spec():
    assert p.PROTOCOL_TAG == b"P2PCN1"
    assert p.MAX_FRAME_LEN == 262144 + 16
    assert (p.HANDSHAKE, p.BITFIELD, p.REQUEST, p.PIECE, p.HAVE) == (0, 1, 2, 3, 4)
    assert p.MSG_NAMES == {0: "HANDSHAKE", 1: "BITFIELD", 2: "REQUEST", 3: "PIECE", 4: "HAVE"}


def test_handshake_wire_layout_and_round_trip():
    frame = p.encode_handshake(INFO_HASH, PEER_ID)
    assert frame[:5] == struct.pack(">IB", 59, p.HANDSHAKE)
    assert frame[5:] == b"P2PCN1" + INFO_HASH + PEER_ID
    msg_type, payload = read_from(frame)
    assert msg_type == p.HANDSHAKE
    assert p.decode_handshake(payload) == (b"P2PCN1", INFO_HASH, PEER_ID)


@pytest.mark.parametrize("info_hash, peer_id", [
    (b"\x00" * 31, PEER_ID), (b"\x00" * 33, PEER_ID),
    (INFO_HASH, b"\x00" * 19), (INFO_HASH, b"\x00" * 21),
])
def test_encode_handshake_rejects_bad_lengths(info_hash, peer_id):
    with pytest.raises(ValueError):
        p.encode_handshake(info_hash, peer_id)


@pytest.mark.parametrize("size", [0, 57, 59])
def test_decode_handshake_rejects_bad_length(size):
    with pytest.raises(ProtocolError):
        p.decode_handshake(b"\x00" * size)


def test_bitfield_round_trip():
    have = [i % 3 == 0 for i in range(200)]
    msg_type, payload = read_from(p.encode_bitfield(have))
    assert msg_type == p.BITFIELD
    assert len(payload) == 25
    assert p.bytes_to_bits(payload, 200) == have


def test_bitfield_msb_first_order():
    assert p.bits_to_bytes([True] + [False] * 7) == b"\x80"
    assert p.bits_to_bytes([False] * 7 + [True]) == b"\x01"
    ten = [False] * 10
    ten[9] = True
    assert p.bits_to_bytes(ten) == b"\x00\x40"
    assert p.bytes_to_bits(b"\x80\x00", 10) == [True] + [False] * 9


def test_bitfield_all_zero_and_empty():
    assert p.bits_to_bytes([False] * 200) == b"\x00" * 25
    assert p.bits_to_bytes([]) == b""
    assert p.bytes_to_bits(b"", 0) == []
    msg_type, payload = read_from(p.encode_bitfield([]))
    assert (msg_type, payload) == (p.BITFIELD, b"")


def test_bitfield_rejects_nonzero_spare_bits():
    with pytest.raises(ProtocolError):
        p.bytes_to_bits(b"\x00\x20", 10)  # bit for piece 10 is a spare bit
    with pytest.raises(ProtocolError):
        p.bytes_to_bits(b"\x01", 7)


@pytest.mark.parametrize("data, n", [(b"\x00", 9), (b"\x00\x00", 8), (b"", 1)])
def test_bitfield_rejects_wrong_length(data, n):
    with pytest.raises(ProtocolError):
        p.bytes_to_bits(data, n)


@pytest.mark.parametrize("encode, msg_type", [(p.encode_request, p.REQUEST), (p.encode_have, p.HAVE)])
@pytest.mark.parametrize("index", [0, 1, 199, 2 ** 32 - 1])
def test_index_messages_round_trip(encode, msg_type, index):
    frame = encode(index)
    assert frame == struct.pack(">IBI", 5, msg_type, index)
    got_type, payload = read_from(frame)
    assert got_type == msg_type
    assert p.decode_index(payload) == index


@pytest.mark.parametrize("index", [-1, 2 ** 32, 1.0, "3"])
def test_index_out_of_range_rejected(index):
    for encode in (p.encode_request, p.encode_have):
        with pytest.raises(ValueError):
            encode(index)
    with pytest.raises(ValueError):
        p.encode_piece(index, b"x")


@pytest.mark.parametrize("size", [0, 3, 5])
def test_decode_index_rejects_bad_length(size):
    with pytest.raises(ProtocolError):
        p.decode_index(b"\x00" * size)


@pytest.mark.parametrize("size", [0, 1, 1000, 262144])
def test_piece_round_trip(size):
    data = os.urandom(size)
    frame = p.encode_piece(7, data)
    assert len(frame) == 4 + 1 + 4 + size
    msg_type, payload = read_from(frame)
    assert msg_type == p.PIECE
    assert p.decode_piece(payload) == (7, data)


def test_piece_at_exact_frame_limit():
    data = b"\xab" * (p.MAX_FRAME_LEN - 5)
    msg_type, payload = read_from(p.encode_piece(1, data))
    assert p.decode_piece(payload) == (1, data)
    with pytest.raises(ValueError):
        p.encode_piece(1, data + b"x")


def test_decode_piece_rejects_short_payload():
    with pytest.raises(ProtocolError):
        p.decode_piece(b"\x00\x00\x00")


def test_keepalive():
    assert p.encode_keepalive() == b"\x00\x00\x00\x00"
    assert read_from(p.encode_keepalive()) is None


def test_split_reads_byte_by_byte():
    frames = [
        p.encode_handshake(INFO_HASH, PEER_ID),
        p.encode_keepalive(),
        p.encode_bitfield([True, False, True]),
        p.encode_request(5),
        p.encode_piece(5, b"hello world"),
        p.encode_have(5),
    ]
    results = read_from(b"".join(frames), chunk=1, count=len(frames))
    assert results == [
        (p.HANDSHAKE, b"P2PCN1" + INFO_HASH + PEER_ID),
        None,
        (p.BITFIELD, b"\xa0"),
        (p.REQUEST, struct.pack(">I", 5)),
        (p.PIECE, struct.pack(">I", 5) + b"hello world"),
        (p.HAVE, struct.pack(">I", 5)),
    ]


def test_oversized_frame_rejected_before_payload_is_sent():
    header = struct.pack(">IB", p.MAX_FRAME_LEN + 1, p.PIECE)
    # No payload and no EOF: the reader must fail on the header alone.
    with pytest.raises(ProtocolError):
        read_from(header, eof=False)


def test_custom_max_len():
    frame = p.encode_piece(0, b"x" * 100)

    async def run(max_len):
        reader = asyncio.StreamReader()
        reader.feed_data(frame)
        return await p.read_message(reader, max_len=max_len)

    with pytest.raises(ProtocolError):
        asyncio.run(run(104))
    assert asyncio.run(run(105))[0] == p.PIECE


@pytest.mark.parametrize("msg_type", [5, 99, 255])
def test_unknown_type_rejected(msg_type):
    with pytest.raises(ProtocolError):
        read_from(struct.pack(">IB", 1, msg_type), eof=False)


@pytest.mark.parametrize("msg_type, payload_len", [
    (p.HANDSHAKE, 0), (p.HANDSHAKE, 57), (p.HANDSHAKE, 59),
    (p.REQUEST, 0), (p.REQUEST, 3), (p.REQUEST, 5),
    (p.HAVE, 3), (p.HAVE, 8),
    (p.PIECE, 0), (p.PIECE, 3),
])
def test_wrong_payload_size_rejected(msg_type, payload_len):
    frame = struct.pack(">IB", 1 + payload_len, msg_type) + b"\x00" * payload_len
    with pytest.raises(ProtocolError):
        read_from(frame)


def test_eof_mid_frame_raises_incomplete_read():
    frame = p.encode_piece(3, b"abcdef")
    with pytest.raises(asyncio.IncompleteReadError):
        read_from(frame[:-2])
    with pytest.raises(asyncio.IncompleteReadError):
        read_from(b"\x00\x00")
