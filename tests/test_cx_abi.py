"""Check guest symbol selection without shipping an SDK or a system image."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from cx_guest.check_abi import (
    SUBSYSTEM,
    SYMBOLS,
    check_menu_image,
    entries,
    macro,
    read_idc,
)

ROOT = Path(__file__).resolve().parents[1]


class GuestABI(unittest.TestCase):
    def test_settings_menu(self) -> None:
        for cas, settings, create, enable, append in (
            (False, 0x109D9B0C, 0x1025E0CC, 0x1025E008, 0x1025E0B0),
            (True, 0x10A418B0, 0x1025EAD8, 0x1025EA14, 0x1025EABC),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "settings.bin"
                for first in (create, enable):
                    with path.open("wb") as f:
                        for site, to in ((0xAC, first), (0xBC, enable), (0xC8, append)):
                            delta = (to - settings - site - 8) // 4
                            f.seek(settings - 0x10000000 + site)
                            f.write((0xEB000000 | (delta & 0xFFFFFF)).to_bytes(4, "little"))
                    if first == create:
                        check_menu_image(path, cas)
                    else:
                        with self.assertRaisesRegex(ValueError, "Settings call mismatch"):
                            check_menu_image(path, cas)

    def test_both_compiled_tables(self) -> None:
        self.assertEqual(len({macro(k) for k in SYMBOLS}), len(SYMBOLS))
        for cas, word, dialog, read, documents in (
            (0, 0x10429EC0, 0x10041538, 0x10492DD0, 0x100219C4),
            (1, 0x1042AEE0, 0x10041648, 0x10493DF0, 0x100219C0),
        ):
            # These services move by three different amounts between the images.
            source = f"""
            #include "src/save_service/pn_guest_64.h"
            _Static_assert(PNG_OS_WORD == {word}, "version");
            _Static_assert(PNG_SHOW_DIALOG_BOX2 == {dialog}, "dialog");
            _Static_assert(PNG_READ == {read}, "VFS");
            _Static_assert(PNG_GET_DOCUMENTS_DIR == {documents}, "documents");
            """
            for symbol in SYMBOLS:
                source += f'_Static_assert(({macro(symbol)} & 3u) == 0, "{symbol}");\n'
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-fsyntax-only",
                    f"-DPN_GUEST_CAS={cas}",
                    "-x",
                    "c",
                    "-",
                ],
                cwd=ROOT,
                text=True,
                input=source,
                check=True,
            )

    def test_duplicate_names_and_ambiguous_sites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            table = Path(tmp) / "sample.idc"
            rows = [
                f'MakeName(0x{SUBSYSTEM.get(k, 0x1001):04x}{4 * i:04x}, "{k}");'
                for i, k in enumerate(SYMBOLS)
            ]
            # Simulate a later GUI wrapper with the same label and a disabled line.
            rows.extend(
                [
                    'MakeName(0x10010000, "unlink");',
                    '// MakeName(0x10491100, "unlink");',
                ]
            )
            table.write_text("\n".join(rows))
            labels = read_idc(table)
            self.assertEqual(entries(labels, table.name)["unlink"] >> 16, 0x1049)
            labels["unlink"].add(0x10491100)
            with self.assertRaisesRegex(ValueError, "ambiguous unlink"):
                entries(labels, table.name)
            del labels["unlink"]
            with self.assertRaisesRegex(ValueError, "missing .*unlink"):
                entries(labels, table.name)
