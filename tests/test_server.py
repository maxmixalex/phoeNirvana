import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from phoenand.protocol import PROGRAM, READ, request, decode_reply


class ServerTests(unittest.TestCase):
    def test_real_process_binary_transport_and_reopen_retry(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "standalone.sqlite"
            created = subprocess.run([sys.executable, "-m", "phoenand", "create", str(db)],
                                     capture_output=True, check=True, timeout=5)
            image_id = bytes.fromhex(json.loads(created.stdout)["image_uuid"])
            ticket = bytes.fromhex("11223344556677889900aabbccddeeff")
            program = request(PROGRAM, 1, ticket, image_id=image_id,
                              page=5, column=2048, length=3, payload=b"ABC")
            read = request(READ, 2, ticket, image_id=image_id,
                           page=5, column=2048, length=3)

            def serve(frames):
                data = b"".join(struct.pack("<I", len(f)) + f for f in frames)
                result = subprocess.run([sys.executable, "-m", "phoenand", "serve", str(db),
                                         "--ticket", ticket.hex()], input=data,
                                        capture_output=True, timeout=5, check=True)
                replies = []
                off = 0
                while off < len(result.stdout):
                    n, = struct.unpack_from("<I", result.stdout, off)
                    off += 4
                    replies.append(result.stdout[off:off+n]); off += n
                self.assertEqual(off, len(result.stdout))
                return replies

            first = serve([program])[0]
            replies = serve([program, read])
            self.assertEqual(first, replies[0])
            self.assertEqual(decode_reply(first, program).generation, 1)
            self.assertEqual(decode_reply(replies[1], read).payload, b"ABC")

    def test_oversized_transport_fails_before_allocating_page(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "standalone.sqlite"
            subprocess.run([sys.executable, "-m", "phoenand", "create", str(db)],
                           capture_output=True, check=True, timeout=5)
            result = subprocess.run([sys.executable, "-m", "phoenand", "serve", str(db),
                                     "--ticket", "11" * 16], input=struct.pack("<I", 0xffffffff),
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
