"""PNOS file installation manifest. Two paths refer to one stored ZIP member."""

import io
import struct
import zipfile
from zlib import crc32

MAGIC = b"PNFILES1"
ENTRY = struct.Struct("<4IHH16s")
HEADER = struct.Struct("<8sII")
# Directory keys used by the TI REL name lookup for these exact short names.
PYLIB = {
    "ti_hub.tns": 0x1400,
    "ti_image.tns": 0x5333,
    "ti_plotlib.tns": 0x8390,
    "ti_rover.tns": 0x6303,
    "ti_system.tns": 0xD537,
}
DIR, PACKAGE, EMBED, LOG, FILE = range(5)


def install_manifest(outer: bytes, noncas: bool, python_libraries: bool) -> bytes:
    """Write file descriptors and their payloads, with no disk-size dependency."""
    entries = bytearray()
    data = bytearray()

    def add(kind: int, name: str, key: int, parent: int, body: bytes, at: int = -1) -> None:
        if at == -1:
            at = len(data)
            if kind != LOG:
                data.extend(body)
        entries.extend(
            ENTRY.pack(kind, len(body), at, crc32(body), key, parent, name.encode("ascii"))
        )

    with zipfile.ZipFile(io.BytesIO(outer)) as archive:
        embed = archive.read("embedresources.zip")
        offset = outer.find(embed)
        if offset < 0:
            raise ValueError("embedresources.zip must be stored verbatim")
        add(
            PACKAGE,
            "phoe-os.tco2" if noncas else "phoe-os.tcc2",
            0xA5A0 if noncas else 0xA588,
            0,
            outer,
        )
        add(EMBED, "phoe-embed.zip", 0x973C, 0, embed, offset)
        add(LOG, "phoe-log.bin", 0xA63C, 0, b"\xff" * (2 << 20))
        if python_libraries:
            add(DIR, "documents", 0x900B, 0, b"")
            add(DIR, "PyLib", 0x09CC, 4, b"")
            with zipfile.ZipFile(io.BytesIO(archive.read("resources.zip"))) as resources:
                for name, key in PYLIB.items():
                    add(FILE, name, key, 5, resources.read("documents/PyLib/" + name))
    return HEADER.pack(MAGIC, len(entries) // ENTRY.size, crc32(entries)) + entries + data
