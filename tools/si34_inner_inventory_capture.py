"""Bounded host decoder for the original-REL container capture diagnostic.

The stream is an observed transport, not an installation artifact. This parser
alone cannot establish native execution, no-write audit, source pairing, or
inner filesystem correctness. Those proofs remain separate required stages.
"""
import hashlib
import struct

MAGIC=0x31584550
SECTOR=2048
FILE_BYTES=16799744
ARENA_BYTES=0x11e00000-0x11140000
HEADER_BYTES=128


def decode(data, *, expected_bytes=FILE_BYTES, maximum_bytes=ARENA_BYTES):
    """Return fully checked bytes; reject partial/extra/ambiguous records."""
    def check(ok,why):
        if not ok: raise ValueError(why)
    check(HEADER_BYTES<=len(data)<=maximum_bytes,'bounded capture required')
    magic,version,status,size,read_bytes,sectors,error,used=struct.unpack_from('<8I',data)
    check((magic,version,status,error)==(MAGIC,2,2,0),'incomplete native capture')
    check(size==expected_bytes and read_bytes==size and size%SECTOR==0 and
          sectors==size//SECTOR,'complete file length/count required')
    check(HEADER_BYTES<=used<=len(data) and not any(data[used:]),'nonzero trailing capture bytes')
    fd,end,seek,eof,close,opens,closes,reads,failure,arena=struct.unpack_from('<10I',data,64)
    check(fd<0x80000000 and end==size and seek==eof==close==failure==0 and
          opens==closes==1 and reads==(size+8191)//8192+1 and arena==ARENA_BYTES,
          'native read/EOF/close receipts differ')
    check(not any(data[104:128]),'reserved receipt fields nonzero')
    result=bytearray();at=HEADER_BYTES
    for index in range(sectors):
        check(at+8<=used,'short sector record')
        number,kind=struct.unpack_from('<2I',data,at);at+=8
        check(number==index and kind in (0,1,2),'unordered or unknown sector record')
        if kind==2:
            check(at+SECTOR<=used,'short raw sector')
            block=data[at:at+SECTOR];at+=SECTOR
            check(block not in (bytes(SECTOR),b'\xff'*SECTOR),'noncanonical raw fill sector')
        else:block=bytes(SECTOR)if kind==0 else b'\xff'*SECTOR
        result.extend(block)
    check(at==used,'extra capture record')
    check(hashlib.sha256(result).digest()==data[32:64],'complete native file hash differs')
    return bytes(result)
