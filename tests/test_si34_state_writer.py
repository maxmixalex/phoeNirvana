# SPDX-License-Identifier: MIT
"""Run the deployed writer as Lua 5.1 (pip install lupa).

This exercises the generated state grammar independently of the document
writer. A real ScriptApp close and reopen is a separate model test.
"""
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
from si34_state_writer import WRITER, OFFSET, LENGTH, apply_state_writer, writer_source
try:
    from lupa.lua51 import LuaRuntime
except ImportError:
    LuaRuntime = None


class Source(unittest.TestCase):
    def test_resource_fits(self):
        source = writer_source(WRITER.read_bytes())
        self.assertTrue(source and source.isascii() and b'\0' not in source)
        self.assertLessEqual(len(source), LENGTH)

    def test_foreign_resource_is_not_written(self):
        image = bytearray(OFFSET + LENGTH + 1)
        preimage = bytes(image)
        with self.assertRaises(ValueError):
            apply_state_writer(image, preimage)
        self.assertEqual(image, preimage)


@unittest.skipUnless(LuaRuntime, 'requires the Lua 5.1 runtime in lupa')
class Writer(unittest.TestCase):
    def setUp(self):
        self.lua = LuaRuntime(encoding=None, register_eval=False,
                              register_builtins=False)
        self.dump = self.lua.compile(writer_source(WRITER.read_bytes()).ljust(LENGTH, b' '))

    def roundtrip(self, value):
        text = self.dump(value)
        self.assertTrue(text.isascii())
        self.assertFalse(any(c in text for c in (b'\0', b'<', b'&', b']]>')))
        return self.lua.execute(text)

    def test_every_byte_including_digit_boundaries(self):
        key = b''.join(bytes([x]) + b'012' for x in range(256))
        value = self.lua.table_from({key: key, b'': b'', b'utf8': '汉字'.encode()})
        restored = self.roundtrip(value)
        for k in value:
            self.assertEqual(value[k], restored[k])

    def test_guest_integer_does_not_need_extended_format(self):
        self.lua.execute(b"""
            local original = string.format
            string.format = function(fmt, n)
                if fmt == '%.17g' and n == 1048576 then
                    return '1048575.999999999'
                end
                return original(fmt, n)
            end
        """)
        t = self.lua.table_from({b'length': 1048576, 1048576: b'valid'})
        saved = self.lua.compile(writer_source(WRITER.read_bytes()))(t)
        self.assertNotIn(b'1048575.', saved)
        restored = self.lua.execute(saved)
        self.assertEqual((restored.length, restored[1048576]), (1048576, b'valid'))

    def test_distinct_float_keys_and_nonfinite_values(self):
        state = self.lua.execute(b"""
            local upper = 1 + 2^-52
            return {[1]='lower', [upper]='upper', near=upper,
                    [1/0]='positive', neg=-1/0, nan=0/0}
        """)
        text = self.dump(state)
        fresh = LuaRuntime(encoding=None, register_eval=False, register_builtins=False)
        self.assertTrue(fresh.execute(b"""
            local restore = assert(loadstring(...))
            setfenv(restore, {})
            local state = restore()
            return state[1]=='lower' and state[1+2^-52]=='upper'
               and state.near==1+2^-52 and state[1/0]=='positive'
               and state.neg==-1/0 and state.nan~=state.nan
        """, text))

    def test_references_and_cycles(self):
        obj = self.lua.execute(b"""
            local t = {numbers={11, false, -2.5}, [false]='ok'}
            t.shared = t.numbers
            t.loop = t
            t.shared.parent = t
            return t
        """)
        restored = self.roundtrip(obj)
        check = self.lua.eval(b"""
            function(t)
                return t.loop==t and t.shared==t.numbers and t.shared.parent==t
                  and t[false]=='ok' and t.numbers[1]==11
                  and t.numbers[2]==false and t.numbers[3]==-2.5
            end
        """)
        self.assertTrue(check(restored))

    def test_ordinary_script_reloads_in_a_new_vm(self):
        fixture = (ROOT/'tests/fixtures/lua_save_state.lua').read_bytes()

        def session():
            lua = LuaRuntime(encoding=None, register_eval=False, register_builtins=False)
            lua.execute(b"""
                on = {}
                platform = {window = {invalidate = function() end}}
                document = {markChanged = function() changed = true end}
            """)
            lua.execute(fixture)
            return lua

        live = session()
        for key, size, checksum, revision in ((b'a', 65536, 0x6e2890fc, 1),
                                               (b'm', 262144, 0xb3ea440b, 2),
                                               (b'h', 1048576, 0x83761038, 3)):
            live.globals().on.charIn(key)
            self.assertTrue(live.globals().changed)
            state = live.globals().on.save()
            self.assertEqual((state.bytes, state.checksum, state.revision),
                             (size, checksum, revision))
            text = live.compile(writer_source(WRITER.read_bytes()))(state)
            self.assertLess(len(text), 2048)
            live = session()
            live.globals().on.restore(live.execute(text))
            restored = live.globals().on.save()
            self.assertEqual(restored.payload, state.payload)
            self.assertEqual(restored.revision, revision)

    def test_folded_binary_in_tight_lua_heap(self):
        # Host Lua allocator cap, not an estimate of TI's available memory.
        def session():
            lua = LuaRuntime(encoding=None, register_eval=False,
                             register_builtins=False, max_memory=768 * 1024)
            lua.execute(b"collectgarbage('setpause',90) collectgarbage('setstepmul',32768)")
            return lua

        writer = writer_source(WRITER.read_bytes()).ljust(LENGTH, b' ')
        for block in (b'Az-9', bytes(range(256))):
            payload = block * (262144 // len(block))
            live = session()
            state = live.table_from({b'one': payload, b'two': payload})
            text = live.compile(writer)(state)
            self.assertLess(len(text), 4096)
            fresh = session()
            restored = fresh.execute(text)
            self.assertEqual(restored.one, payload)
            self.assertEqual(restored.two, payload)
            self.assertIsNone(fresh.globals().z)

    def test_nearly_equal_halves_and_binary_chunk_tail(self):
        # No sampled-prefix matching. The last partial encode block must
        # not append stale bytes from the previous block.
        half = hashlib.shake_256(b'half').digest(65536)
        for payload in (half + b'x' + half,
                        half + half[:-1] + bytes([half[-1] ^ 1]),
                        half + b'\0"9<&]]>'):
            self.assertEqual(self.roundtrip(payload), payload)

    def test_restore_needs_no_library_or_script_globals(self):
        self.lua.execute(b"""
            string.rep = function() error('script override') end
            s = 'outer s'
            z = 'outer z'
        """)
        key = bytes(range(256))
        data = key * 1024
        encoded = self.dump(self.lua.table_from({key: data, b'z': b'\0"\n\t9\xff'}))
        fresh = LuaRuntime(encoding=None, register_eval=False, register_builtins=False)
        restored = fresh.execute(b"""
            local f = assert(loadstring(...))
            local isolated = {}
            setfenv(f, isolated)
            local state = f()
            assert(next(isolated) == nil)
            return state
        """, encoded)
        self.assertEqual((restored[key], restored.z), (data, b'\0"\n\t9\xff'))
        self.assertEqual((self.lua.globals().s, self.lua.globals().z),
                         (b'outer s', b'outer z'))

    def test_shared_large_value_reuses_the_written_path(self):
        payload = hashlib.shake_256(b'opaque').digest(4096)
        obj = self.lua.table_from({b'a': payload, b'b': payload})
        self.assertLess(len(self.dump(obj)), len(self.dump(payload)) + 128)
        restored = self.roundtrip(obj)
        self.assertEqual((restored.a, restored.b), (payload, payload))

    def test_large_states(self):
        for n in (65536, 262144):
            with self.subTest(n=n):
                # Distinct text and incompressible binary. Include embedded
                # zeros, quotations and decimal digits following escapes.
                for s in (b'Az-9' * (n // 4), hashlib.shake_256(b'bin').digest(n)):
                    obj = self.lua.table_from({b'payload': s})
                    restored = self.roundtrip(obj)
                    self.assertEqual(restored[b'payload'], s)
                    if s.startswith(b'Az-9'):
                        self.assertLessEqual(len(self.dump(obj)), n + 64)


if __name__ == '__main__':
    unittest.main()
