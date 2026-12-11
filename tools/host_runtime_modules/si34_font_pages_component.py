"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import struct
from host_runtime_modules.si34_memory_fontbanks import BASE, require
MODULE = 292315136
STACK, STOP, TEXT = (603979776, 620756992, 637534208)
ALLOCATE, FREE, MALLOC = (272274436, 272765160, 272765216)
MONO_SOURCE = [272826780, 272826864, 272826900, 272827104, 272827144, 272827172, 272827388, 272827432, 272827464, 272827708, 272827820, 272827900, 272827956, 272825724, 272825972, 272826240]
DIRECT_FONT = [272503272, 272503304, 272503356, 272503400, 272503420, 272504428, 272504464, 272504484, 272504496]

def wrappers(evidence, raw):
    rows = []
    asm = ['.syntax unified', '.arm', '.text']
    for address in DIRECT_FONT + MONO_SOURCE:
        w = struct.unpack_from('<I', raw, address - BASE)[0]
        rn = w >> 16 & 15
        rd = w >> 12 & 15
        if w & 201326592 == 67108864:
            size = 1 if w & 4194304 else 4
            signed = False
            require(evidence, w & 1048576 and w & 16777216 and (not w & 2097152), 'simple preindexed load')
            reg = bool(w & 33554432)
            off = w & 4095
            require(evidence, not reg or not off & 4080, 'unshifted source index')
        else:
            require(evidence, w & 235929744 == 1048720 and w & 16777216 and (not w & 2097152), 'extra load')
            size = 1 if w & 64 else 2
            signed = bool(w & 64)
            reg = not bool(w & 4194304)
            off = w & 15 if reg else w >> 4 & 240 | w & 15
        require(evidence, rn < 13 and rd < 13, 'scalar general registers')
        name = 'pnv_load_' + hex(address)[2:]
        lines = ['.global ' + name, '.type ' + name + ',%function', name + ':', 'sub sp,sp,#8', 'push {r0-r12,lr}', 'mrs ip,cpsr', 'str ip,[sp,#56]', 'ldr r0,[sp,#%d]' % (rn * 4)]
        if reg:
            lines += ['ldr r3,[sp,#%d]' % (off * 4), ('add' if w & 8388608 else 'sub') + ' r0,r0,r3']
        elif off:
            lines += [('add' if w & 8388608 else 'sub') + ' r0,r0,#%d' % off]
        lines += ['mov r1,#%d' % size]
        if address in MONO_SOURCE:
            lines += ['mvn r2,#0']
        elif address in DIRECT_FONT[:5]:
            lines += ['ldr r2,[sp,#12]', 'ldr r3,[r2,#0x8c]', 'add r2,r2,r3']
        else:
            lines += ['mvn r2,#1']
        lines += ['bl pnv_read']
        if signed:
            lines += ['lsl r0,r0,#24', 'asr r0,r0,#24']
        lines += ['str r0,[sp,#%d]' % (rd * 4), 'ldr ip,[sp,#56]', 'msr cpsr_f,ip', 'pop {r0-r12,lr}', 'add sp,sp,#8', 'ldr pc,=' + hex(address + 4), '.ltorg']
        asm += lines
        rows.append(dict(address=address, before=w, symbol=name, bytes=size, signed=signed, identity='native-source-bitmap-inside-critical' if address in MONO_SOURCE else 'actual-font-r3' if address in DIRECT_FONT[:5] else 'current-font-inside-critical'))
    asm += ['.section .note.GNU-stack,"",%progbits']
    return ('\n'.join(asm) + '\n', rows)
