"""The stock PNOS builder and the actual offline editor, using synthetic ZIPs."""

import io
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from zlib import crc32

from boot_disk39 import PYLIB, stock_resources
from boot_package import ENTRY, OS, PROFILE, pnos
from pnos_resources import compact, expand

EDITOR = Path(__file__).resolve().parents[1] / "tools/pnos/pnos.html"


def archive(entries: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as out:
        for key, body in entries.items():
            item = zipfile.ZipInfo(key)
            item.create_system = 3
            item.external_attr = 0o100444 << 16
            out.writestr(item, body)
    return stream.getvalue()


def resources(libraries: tuple[str, ...]) -> dict[str, bytes]:
    return {
        "samples.zip": archive({"copysamples": b"a\ntest\n", "locales/a": b"sample"}),
        "resources.zip": archive({"documents/PyLib/" + f: f.encode() for f in libraries}),
        "embedresources.zip": archive({"common": b"shared"}),
    }


def catalog(tag: bytes, key: int, identity: bytes) -> bytes:
    size = 528 if tag == b"PNGUES05" else 1552
    index = (tag + ENTRY.pack(key, size + 68, 512, 16)).ljust(size - 4, b"\0")
    profile = PROFILE.pack(1, identity, b"6.4.0.74 CAS")
    row = struct.pack("<I", crc32(index[8:12] + profile)) + profile
    return (
        index
        + struct.pack("<I", crc32(index))
        + row
        + (b"" if tag in (b"PNGUES08", b"PNGUES09") else bytes(140))
    )


class PnosOptions(unittest.TestCase):
    def test_streaming_references(self) -> None:
        files = resources(PYLIB)
        files["embedresources.zip"] = archive({"large": bytes(range(256)) * 700})
        section = stock_resources(archive(files), "tcc2").manifest
        packed = compact(section)
        self.assertTrue(packed.startswith(b"PNFILES2"))
        self.assertEqual(expand(packed), section)
        self.assertEqual(expand(section), section)
        table = 16 + 36 * struct.unpack_from("<I", packed, 8)[0]
        count = struct.unpack_from("<I", packed, table)[0]
        for bad in ((0, 0, 1), (0xFFFFFFFE, 0, 64), (4096, 4000, 128), (4096, 0, 0)):
            # A valid table checksum cannot authorize a forward reference.
            data = bytearray(packed)
            pos = table + 8
            struct.pack_into("<III", data, pos, *bad)
            struct.pack_into("<I", data, table + 4, crc32(data[pos : pos + count * 12]))
            with self.assertRaisesRegex(ValueError, "range"):
                expand(bytes(data))

    def test_defaults_come_from_available_resources(self) -> None:
        for suffix in ("tco2", "tcc2", "tct2"):
            for libs, expected in [((), 2), (PYLIB, 3)]:
                files = stock_resources(archive(resources(libs)), suffix)
                self.assertEqual(
                    (files.samples, files.libraries, files.mask), (1, len(libs), expected)
                )
        with self.assertRaisesRegex(ValueError, "incomplete"):
            stock_resources(archive(resources(PYLIB[:-1])), "tco2")

    @unittest.skipUnless(shutil.which("node"), "Node is required to execute the editor")
    def test_editor_round_trip(self) -> None:
        script = EDITOR.read_text(encoding="utf-8").split("<script>")[1].split("</script>")[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for libs, name in [((), "early"), (PYLIB, "full")]:
                files = stock_resources(archive(resources(libs)), "tcc2")
                # Old 5.x packages set the Python bit on a sample-only package.
                data = pnos(0x1E064074, b"main", b"", bytes(32), files.manifest, 3 if libs else 1)
                (root / name).write_bytes(data)
            for tag in (b"PNGUES05", b"PNGUES06", b"PNGUES07", b"PNGUES08", b"PNGUES09"):
                (root / tag.decode()).write_bytes(catalog(tag, 0x1E064074, bytes(32)))
            original = {"manifest.txt": b"# TI-Nspire.tcc2 \n6.40.74 \n", **resources(PYLIB)}
            (root / "original").write_bytes(archive(original))
            subprocess.run(
                ["node", "-"],
                cwd=root,
                input=script_header + script + script_tests,
                text=True,
                check=True,
                timeout=20,
            )
            saved = (root / "saved").read_bytes()
            self.assertEqual(saved, (root / "full").read_bytes())
            self.assertEqual(OS.unpack_from((root / "normalized").read_bytes())[6], 2)


script_header = """
const fs = require("node:fs"), assert = require("node:assert/strict"), controls = {};
const document = {getElementById(id){return controls[id] ??= {files:[],style:{}}}};
const bytes = file => new Uint8Array(fs.readFileSync(file));
"""
script_tests = """
(async () => {
 const choose = async (name, data) => {$(name).files=[new Blob([data])];await load()};
 await choose("base",bytes("early"));
 for(const tag of ["PNGUES05","PNGUES06","PNGUES07","PNGUES08","PNGUES09"]){
   await choose("runtime",bytes(tag));assert.equal($("save").disabled,false);
 }
 assert.equal($("python").disabled,true);assert.equal($("python").checked,false);
 assert.equal($("examples").checked,true);
 fs.writeFileSync("normalized",await build(selected,true,false));
 await choose("base",bytes("full"));
 assert.equal($("python").disabled,false);assert.equal($("python").checked,true);
 const source=selected;
 for(const mask of [3,2,1,0]){
   const data=await build(source,!!(mask&2),!!(mask&1));
   assert.equal(get(data,28),mask);await choose("base",data);
   assert.equal($("examples").checked,!!(mask&2));
   assert.equal($("examples").disabled,!(mask&2));
   assert.equal($("python").checked,!!(mask&1));
   assert.equal($("python").disabled,false);
 }
 $("python").checked=true;
 await choose("update",bytes("original"));
 assert.equal($("examples").checked,true);assert.equal($("python").checked,true);
 fs.writeFileSync("saved",await build(selected,true,true));
 const bad=bytes("PNGUES09");bad[bad.length-1]^=1;
 await choose("runtime",bad);
 assert.equal($("save").disabled,true);assert.equal($("examples").checked,false);
})().catch(error=>{console.error(error);process.exitCode=1});
"""
