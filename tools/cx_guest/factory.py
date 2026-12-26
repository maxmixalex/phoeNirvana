"""Create only the blank three-file CX II non-CAS REL volume, without any OS code.

All pages here are new. There is intentionally no in-place update entry point.
The inline root directory uses three fixed lookup hashes for our three names.
"""

from struct import pack_into
from zlib import crc32

from grow_disk import CX_PREFIX, B, check

PAGES = (16 << 20) // B
ENTRIES = (B - 64) // 4
STAMP = 0x00011EF9B4758000
NAMES = {"phoe-os.tco2": 0xA5A0, "phoe-embed.zip": 0x973C, "phoe-log.bin": 0xA63C}


def inode(number: int, size: int, flags: int) -> bytearray:
    page = bytearray(B)
    pack_into("<4sIIIQQQI", page, 0, b"INOD", number, size, 0, STAMP, STAMP, STAMP, flags)
    return page


def directory(name: str, number: int) -> bytes:
    entry = bytearray(48)
    text = name.encode("utf-16-le")
    # First record contains the lookup key and inode. Two name fragments
    # follow, each with a two-byte continuation count and seven UTF-16 units.
    pack_into("<BHB3xBxBxB", entry, 0, 0x80, NAMES[name], 48, len(text), 1, number)
    pack_into("<H14sH14s", entry, 16, 2, text[:14], 1, text[14:])
    return bytes(entry)


def pointers(page: bytearray, values: range) -> None:
    page[64:] = b"\xff" * (B - 64)
    pack_into(f"<{len(values)}I", page, 64, *values)


def blank(resources: dict[str, bytes]) -> bytearray:
    files = {**resources, "phoe-log.bin": b"\xff" * (2 << 20)}
    if files.keys() != NAMES.keys() or "phoe-log.bin" in resources:
        raise ValueError("expected the two non-CAS resource files")
    image = bytearray(PAGES * B)

    def store(lba: int, page: bytes | bytearray) -> None:
        if len(page) != B or not 0 <= lba < PAGES:
            raise ValueError("invalid factory sector")
        image[lba * B : (lba + 1) * B] = page

    master = bytearray(B)
    pack_into("<4s5IQI", master, 64, b"MAST", 0x010D047E, B, PAGES, 3, 6, STAMP, 2)
    check(master, 108)
    store(0, master)

    # Pages 1..6 hold two independent IMAP/META banks. The first user
    # allocation starts after the inline index and root directory.
    root = inode(2, 48 * len(files), 0x11040)
    index = [int.from_bytes(b"INDX", "little"), 7, 8, 0, 0]
    cursor = 9
    for pos, name in enumerate(NAMES):
        data = files[name]
        count = (len(data) + B - 1) // B
        groups = (count + ENTRIES - 1) // ENTRIES
        if not ENTRIES < count <= ENTRIES * ENTRIES or cursor + 1 + groups + count > PAGES:
            raise ValueError(f"{name} does not fit the indirect factory layout")
        number = len(index)
        file = inode(number, len(data), 0x10102)
        pointers(file, range(number + 1, number + 1 + groups))
        index.append(cursor)
        store(cursor, file)
        root[64 + 48 * pos : 112 + 48 * pos] = directory(name, number)
        cursor += 1
        start = cursor + groups
        for group in range(groups):
            indirect = bytearray(B)
            pack_into("<4sI", indirect, 0, b"INDI", len(index))
            pointers(
                indirect, range(start + group * ENTRIES, start + min((group + 1) * ENTRIES, count))
            )
            index.append(cursor)
            store(cursor, indirect)
            cursor += 1
        image[start * B : start * B + len(data)] = data
        cursor = start + count
    tree = inode(1, len(index) * 4, 0x10140)
    pack_into(f"<{len(index)}I", tree, 64, *index)
    store(7, tree)
    store(8, root)

    # Initially every page through the last data block is allocated. Both
    # generations point at the complete root, with their own map selectors.
    for bank in range(2):
        for segment in range(2):
            bitmap = bytearray(B)
            bitmap[:4] = b"IMAP"
            for i in range(min(cursor - 8160 * segment, 8160)):
                bitmap[8 + i // 4] |= 2 << (2 * (i % 4))
            store(1 + bank * 3 + segment, bitmap)
        meta = bytearray(B)
        pack_into(
            "<4s9I", meta, 0, b"META", 2 + bank, 7, cursor, 1, 4, PAGES - cursor, cursor, 0, 4
        )
        meta[64] = bank * 5
        check(meta, 60)
        store(3 + bank * 3, meta)
    return image


def container(volume: bytearray) -> bytearray:
    """Emit the PNST v3 result of seeding a new disk in four-sector writes.

    Pure offline construction. There is no existing disk to sync or recover.
    Both journal slots contain their actual data, including nonblank tails.
    """
    if len(volume) != PAGES * B:
        raise ValueError("expected a fresh 16 MiB volume")
    uid = CX_PREFIX + bytes([16])
    result = bytearray(11 * B)
    head = bytearray(B)
    pack_into("<8s6I16sI", head, 0, b"PNSTX03", 3, B, B, PAGES, 4, 11 * B, uid, 1)
    check(head, 52)
    result[:B] = head
    for slot in (0, 1):
        at = (1 + slot * 5) * B
        lba = PAGES - 8 + slot * 4
        data = volume[lba * B : (lba + 4) * B]
        generation = PAGES // 4 + slot
        record = bytearray(B)
        pack_into(
            "<8s4IQ4I16s",
            record,
            0,
            b"PNSTJR03",
            1,
            B,
            generation,
            1,
            generation,
            lba,
            4,
            len(data),
            crc32(data),
            uid,
        )
        check(record, 64)
        result[at : at + B] = record
        result[at + B : at + 5 * B] = data
    result.extend(volume)
    return result
