"""Two exact CM31 lower-result observers in a derived private profiling image.

Only instruction addresses, decoded branch targets and the pinned input digest
are source metadata. Original instruction bytes appear only in private build
receipts. The supplied original firmware is never rewritten.
"""
import hashlib
import struct

RAW_SHA='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
BASE=0x10000000
SITES=((0x10396b4c,0x1039d64c,'pnnest_rel31_first_lower'),
       (0x10396d90,0x1039d798,'pnnest_rel31_next_lower'))

def observer_patches(original,symbols):
    if hashlib.sha256(original).hexdigest()!=RAW_SHA:
        raise ValueError('exact original CM31 image required for observer derivation')
    rows=[]
    for site,lower,name in SITES:
        offset=site-BASE;word=struct.unpack_from('<I',original,offset)[0]
        displacement=word&0xffffff
        if displacement&0x800000:displacement-=1<<24
        if word>>28!=14 or (word>>24)&15!=11 or site+8+displacement*4!=lower:
            raise ValueError('original observer call is not the exact expected ARM BL')
        target=symbols.get(name)
        if type(target)is not int or target&3 or not 0x11e00000<=target<0x11f00000:
            raise ValueError('missing aligned private resident observer symbol')
        delta=target-site-8
        if delta&3 or not -(1<<25)<=delta<(1<<25):
            raise ValueError('observer is outside direct ARM BL range')
        after=struct.pack('<I',(14<<28)|(11<<24)|((delta>>2)&0xffffff))
        rows.append(dict(address=site,target=name,target_address=target,
            original_lower=lower,before=original[offset:offset+4].hex(),after=after.hex(),
            kind='scoped-lower-result-observer',
            contract='Original lower function, arguments and return remain unchanged; record exact status only inside active source request scope'))
    return rows

def apply_observers(derived,rows):
    for row in rows:
        offset=row['address']-BASE;before=bytes.fromhex(row['before'])
        if bytes(derived[offset:offset+4])!=before:
            raise ValueError('observer callsite overlaps another derived patch')
        derived[offset:offset+4]=bytes.fromhex(row['after'])
