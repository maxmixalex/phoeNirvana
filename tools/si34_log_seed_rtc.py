"""Bounded RTC MMIO and exact original dispatcher admission for LOGFS only.

Semantics match retained model misc.c rtc_read/rtc_write; epoch is an explicit
constant input. No CPU return values, device descriptors or success flags are
injected by these helpers.
"""
RTC_DESCRIPTOR = 0x10c5d0a4


def check(ok, message):
    if not ok:
        raise ValueError(message)


class RTC:
    def __init__(self, epoch):
        check(type(epoch) is int and 0 <= epoch <= 0xffffffff, 'RTC epoch bounds')
        self.epoch, self.offset, self.events = epoch, 0, []

    def record(self, op, offset, value, pc):
        check(len(self.events) < 64, 'RTC observation limit')
        self.events.append(dict(op=op, offset=offset, value=value, pc=hex(pc)))

    def read(self, offset, size, pc):
        check(size == 4 and offset in (0, 0x14, 0xfe0, 0xfe4, 0xfe8, 0xfec), 'unknown RTC read')
        value = {0: (self.epoch-self.offset)&0xffffffff, 0x14: 0,
                 0xfe0: 0x31, 0xfe4: 0x10, 0xfe8: 4, 0xfec: 0}[offset]
        self.record('read', offset, value, pc)
        return value

    def write(self, offset, size, value, pc):
        check(size == 4 and offset in (4, 8, 0xc, 0x10, 0x1c), 'unknown RTC write')
        check(type(value) is int and 0 <= value <= 0xffffffff, 'RTC write bounds')
        if offset == 8:
            self.offset = self.epoch-value
        self.record('write', offset, value, pc)


def admit_request(word, handle, request, lr):
    check(handle == RTC_DESCRIPTOR and word(handle+0xc) == 1 and word(handle+0x64) == 5,
          'only initialized original RTC device is admitted')
    check(word(handle+0x70) == 0x10016c80 and word(handle+0x40) == handle and
          word(handle+0x44) == 0x494f4452 and word(handle+0x48) == 0x10074aa8,
          'original RTC driver registration differs')
    check(lr == 0x100170e4 and request % 4 == 0 and 0x30300000 <= request <= 0x303fffd8,
          'only original time caller and stack request are admitted')
    check(word(request) == 0x3e9 and word(request+4) == 0 and
          word(request+0x24) % 4 == 0 and 0x30300000 <= word(request+0x24) <= 0x303ffffc,
          'RTC opcode/output contract differs')
    return dict(handle=hex(handle), request=hex(request), opcode=word(request), caller=hex(lr))
