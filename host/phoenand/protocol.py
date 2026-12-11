"""PNV1 bounded virtual-page protocol; all numbers little-endian."""
from dataclasses import dataclass
import struct
import zlib
from .store import NandError

READ, PROGRAM, ERASE, SYNC, RESET, STATUS = range(1, 7)
HEADER = struct.Struct("<4sHHIIIIII16sII8s16s")
MAX_PAGE = 2112
assert HEADER.size == 80


@dataclass(frozen=True)
class Frame:
    opcode: int
    sequence: int
    result: int
    page: int
    column: int
    length: int
    generation: int
    ticket: bytes
    image_id: bytes
    payload: bytes


def _encode(magic, frame):
    if (not isinstance(frame.ticket, bytes) or len(frame.ticket) != 16 or
            not isinstance(frame.image_id, bytes) or len(frame.image_id) != 16):
        raise NandError("ticket and image identity must be exactly sixteen bytes")
    payload = bytes(frame.payload)
    values = (magic, 1, frame.opcode, frame.sequence, frame.result, frame.page,
              frame.column, frame.length, frame.generation, frame.ticket,
              zlib.crc32(payload), 0, b"\0" * 8, frame.image_id)
    raw = bytearray(HEADER.pack(*values) + payload)
    struct.pack_into("<I", raw, 52, zlib.crc32(raw))
    return bytes(raw)


def request(opcode, sequence, ticket, *, image_id, page=0, column=0, length=0, payload=b""):
    frame = Frame(opcode, sequence, 0, page, column, length, 0, ticket, image_id, payload)
    raw = _encode(b"PNV1", frame)
    decode_request(raw)
    return raw


def _decode(raw, magic):
    if not isinstance(raw, bytes) or not 80 <= len(raw) <= 80 + MAX_PAGE:
        raise NandError("invalid frame size")
    fields = HEADER.unpack_from(raw)
    m, version, op, seq, result, page, column, length, generation, ticket, pcrc, fcrc, reserved, image_id = fields
    if m != magic or version != 1 or reserved != b"\0" * 8:
        raise NandError("unknown frame/version/reserved fields")
    if op not in range(1, 7) or not 1 <= seq <= 0xfffffffe or result not in (0, 1):
        raise NandError("unknown opcode/sequence/result")
    if len(ticket) != 16 or not any(ticket) or len(image_id) != 16 or not any(image_id):
        raise NandError("empty session ticket or image identity")
    if length > MAX_PAGE or column > MAX_PAGE or length > MAX_PAGE - column:
        raise NandError("frame crosses page")
    tmp = bytearray(raw)
    struct.pack_into("<I", tmp, 52, 0)
    if zlib.crc32(tmp) != fcrc or zlib.crc32(raw[80:]) != pcrc:
        raise NandError("frame CRC mismatch")
    return Frame(op, seq, result, page, column, length, generation, ticket, image_id, raw[80:])


def decode_request(raw):
    f = _decode(raw, b"PNV1")
    if f.result or f.generation:
        raise NandError("nonzero request response fields")
    expected = f.length if f.opcode == PROGRAM else 0
    if len(f.payload) != expected:
        raise NandError("request payload length mismatch")
    if f.opcode in (READ, PROGRAM) and f.length == 0:
        raise NandError("zero-length page operation")
    if f.opcode == ERASE and (f.column or f.length):
        raise NandError("erase with page payload")
    if f.opcode in (SYNC, RESET, STATUS) and (f.page or f.column or f.length):
        raise NandError("control operation with unexpected address")
    return f


def encode_reply(f, *, result, generation, payload=b""):
    return _encode(b"PNR1", Frame(f.opcode, f.sequence, result, f.page, f.column,
                   f.length, generation, f.ticket, f.image_id, payload))


def decode_reply(raw, original):
    f, req = _decode(raw, b"PNR1"), decode_request(original)
    if (f.opcode, f.sequence, f.page, f.column, f.length, f.ticket, f.image_id) != (
            req.opcode, req.sequence, req.page, req.column, req.length, req.ticket, req.image_id):
        raise NandError("reply does not match request")
    expected = f.length if f.opcode == READ and f.result == 0 else 0
    if len(f.payload) != expected:
        raise NandError("reply payload length mismatch")
    return f
