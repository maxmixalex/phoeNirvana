"""Early keypad, sensor and resume ABIs, shared by the CM and CX linkers."""

from cx_guest.boot import branch
from guest_link import _dest, _put, _word

# No wraparound request path at the last two I2C clocks on this ABI.
# Its shorter sensor poll sequence is linked separately below.
SKIP = (0x1000A56C, 0x1000A638, 0x1001F4FC, 0x1001F560, 0x1001F564, 0x1001F568, 0x1001F56C)


def bind_early(image: bytearray, symbols: dict[int, int], end: int) -> None:
    pin = symbols[0x1001F4FC]
    call = pin + 0x74
    if (
        _word(image, pin) != 0xE5920030
        or _word(image, call) >> 24 != 0xEB
        or _word(image, call + 4) != 0xE1A0A000
        or _dest(_word(image, call + 8), call + 8) != pin + 12
    ):
        raise ValueError("unknown early sensor poll")
    handler = _dest(_word(image, call), call)
    read = handler + 0x28
    if _word(image, read) >> 24 != 0xEB:
        raise ValueError("unknown early sensor read")
    # Use the existing single-report read from the IRQ worker without calling
    # the entire worker during interrupt setup. The original caller owns r4.
    code = (0xE5940004, 0xE3500000, 0x03A00009, 0x13A0000B, 0xE2842E51, 0xE1A01000)
    slot = end - 28
    for i, (off, ins) in enumerate(zip((12, 20, 24, 28, 32, 36), code, strict=True)):
        if _word(image, handler + off) != ins or _word(image, slot + 4 * i):
            raise ValueError("unexpected early sensor read ABI")
        _put(image, slot + 4 * i, ins)
    if _word(image, end - 4):
        raise ValueError("early sensor slot full")
    _put(image, end - 4, branch(end - 4, _dest(_word(image, read), read)))
    _put(image, pin, 0xE5920038)
    _put(image, call, branch(call, slot, True))
