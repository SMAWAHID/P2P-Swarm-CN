"""Peer wire protocol codec (spec Section 7).

Frame: uint32 big-endian length (type byte + payload), uint8 type, payload.
A length of 0 is a KEEPALIVE with no type byte.

Encoders raise ValueError for bad caller input. Anything wrong with bytes that
came off the wire raises ProtocolError, which the peer treats as "close this
connection".
"""
import struct
from typing import Optional, Sequence, List, Tuple

PROTOCOL_TAG = b"P2PCN1"
MAX_FRAME_LEN = 262144 + 16

HANDSHAKE, BITFIELD, REQUEST, PIECE, HAVE = 0, 1, 2, 3, 4
MSG_NAMES = {0: "HANDSHAKE", 1: "BITFIELD", 2: "REQUEST", 3: "PIECE", 4: "HAVE"}

INFO_HASH_LEN = 32
PEER_ID_LEN = 20
HANDSHAKE_PAYLOAD_LEN = len(PROTOCOL_TAG) + INFO_HASH_LEN + PEER_ID_LEN  # 58
INDEX_LEN = 4

_LEN = struct.Struct(">I")
_HEADER = struct.Struct(">IB")
_INDEXED_HEADER = struct.Struct(">IBI")
_MAX_INDEX = 2 ** 32 - 1


class ProtocolError(Exception):
    """A frame from the network is malformed; the connection must be closed."""


def _frame(msg_type: int, payload: bytes) -> bytes:
    if 1 + len(payload) > MAX_FRAME_LEN:
        raise ValueError("frame of %d bytes exceeds MAX_FRAME_LEN" % (1 + len(payload)))
    return _HEADER.pack(1 + len(payload), msg_type) + payload


def _check_index(index: int) -> None:
    if not isinstance(index, int) or not 0 <= index <= _MAX_INDEX:
        raise ValueError("piece index %r out of uint32 range" % (index,))


def encode_keepalive() -> bytes:
    """A zero-length frame."""
    return b"\x00\x00\x00\x00"


def encode_handshake(info_hash: bytes, peer_id: bytes) -> bytes:
    """HANDSHAKE frame: tag + 32-byte info_hash + 20-byte peer_id."""
    if len(info_hash) != INFO_HASH_LEN:
        raise ValueError("info_hash must be %d bytes, got %d" % (INFO_HASH_LEN, len(info_hash)))
    if len(peer_id) != PEER_ID_LEN:
        raise ValueError("peer_id must be %d bytes, got %d" % (PEER_ID_LEN, len(peer_id)))
    return _frame(HANDSHAKE, PROTOCOL_TAG + bytes(info_hash) + bytes(peer_id))


def decode_handshake(payload: bytes) -> Tuple[bytes, bytes, bytes]:
    """Split a HANDSHAKE payload into (tag, info_hash, peer_id).

    The tag is returned, not checked, so the caller decides how to react.
    """
    if len(payload) != HANDSHAKE_PAYLOAD_LEN:
        raise ProtocolError("HANDSHAKE payload must be %d bytes, got %d"
                            % (HANDSHAKE_PAYLOAD_LEN, len(payload)))
    tag_end = len(PROTOCOL_TAG)
    hash_end = tag_end + INFO_HASH_LEN
    return bytes(payload[:tag_end]), bytes(payload[tag_end:hash_end]), bytes(payload[hash_end:])


def bits_to_bytes(have: Sequence[bool]) -> bytes:
    """Pack booleans MSB-first: piece 0 is bit 0x80 of byte 0; spare bits are zero."""
    out = bytearray((len(have) + 7) // 8)
    for i, held in enumerate(have):
        if held:
            out[i >> 3] |= 0x80 >> (i & 7)
    return bytes(out)


def bytes_to_bits(data: bytes, num_pieces: int) -> List[bool]:
    """Unpack a bitfield; ProtocolError on wrong length or non-zero spare bits."""
    expected = (num_pieces + 7) // 8
    if len(data) != expected:
        raise ProtocolError("BITFIELD must be %d bytes for %d pieces, got %d"
                            % (expected, num_pieces, len(data)))
    spare = expected * 8 - num_pieces
    if spare and data[-1] & ((1 << spare) - 1):
        raise ProtocolError("BITFIELD has non-zero spare bits")
    return [bool(data[i >> 3] & (0x80 >> (i & 7))) for i in range(num_pieces)]


def encode_bitfield(have: Sequence[bool]) -> bytes:
    """BITFIELD frame for the given held-pieces list."""
    return _frame(BITFIELD, bits_to_bytes(have))


def _encode_index_msg(msg_type: int, index: int) -> bytes:
    _check_index(index)
    return _INDEXED_HEADER.pack(1 + INDEX_LEN, msg_type, index)


def encode_request(index: int) -> bytes:
    """REQUEST frame for one whole piece."""
    return _encode_index_msg(REQUEST, index)


def encode_have(index: int) -> bytes:
    """HAVE frame announcing a newly verified piece."""
    return _encode_index_msg(HAVE, index)


def decode_index(payload: bytes) -> int:
    """Piece index from a REQUEST or HAVE payload (exactly 4 bytes)."""
    if len(payload) != INDEX_LEN:
        raise ProtocolError("index payload must be 4 bytes, got %d" % len(payload))
    return _LEN.unpack(payload)[0]


def encode_piece(index: int, data: bytes) -> bytes:
    """PIECE frame: index + piece bytes, built with a single concatenation."""
    _check_index(index)
    length = 1 + INDEX_LEN + len(data)
    if length > MAX_FRAME_LEN:
        raise ValueError("PIECE frame of %d bytes exceeds MAX_FRAME_LEN" % length)
    return _INDEXED_HEADER.pack(length, PIECE, index) + data


def decode_piece(payload: bytes) -> Tuple[int, bytes]:
    """Split a PIECE payload into (index, data)."""
    if len(payload) < INDEX_LEN:
        raise ProtocolError("PIECE payload shorter than 4 bytes")
    return _LEN.unpack(payload[:INDEX_LEN])[0], bytes(payload[INDEX_LEN:])


def _check_payload(msg_type: int, payload_len: int) -> None:
    if msg_type == HANDSHAKE and payload_len != HANDSHAKE_PAYLOAD_LEN:
        raise ProtocolError("HANDSHAKE payload must be %d bytes, got %d"
                            % (HANDSHAKE_PAYLOAD_LEN, payload_len))
    if msg_type in (REQUEST, HAVE) and payload_len != INDEX_LEN:
        raise ProtocolError("%s payload must be 4 bytes, got %d"
                            % (MSG_NAMES[msg_type], payload_len))
    if msg_type == PIECE and payload_len < INDEX_LEN:
        raise ProtocolError("PIECE payload shorter than 4 bytes")


async def read_message(reader, max_len: int = MAX_FRAME_LEN) -> Optional[Tuple[int, bytes]]:
    """Read one frame from an asyncio.StreamReader.

    Returns (type, payload), or None for a KEEPALIVE. Raises ProtocolError for an
    oversized frame, an unknown type or a payload of the wrong size; the type and
    size are checked before the payload is read, so a hostile length never makes
    us buffer it. asyncio.IncompleteReadError propagates on EOF.
    """
    (length,) = _LEN.unpack(await reader.readexactly(_LEN.size))
    if length == 0:
        return None
    if length > max_len:
        raise ProtocolError("frame length %d exceeds limit %d" % (length, max_len))
    msg_type = (await reader.readexactly(1))[0]
    if msg_type not in MSG_NAMES:
        raise ProtocolError("unknown message type %d" % msg_type)
    _check_payload(msg_type, length - 1)
    payload = await reader.readexactly(length - 1) if length > 1 else b""
    return msg_type, payload
