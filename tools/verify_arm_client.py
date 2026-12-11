#!/usr/bin/env python3
"""Execute the actual freestanding ARM926 client against the durable backend.

This qualifies this bounded protocol component only. USB, NAND controller
interception, guest OS integration, recovery and physical isolation are absent.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "host"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--deps", required=True, type=Path)
    ap.add_argument("--elf", required=True, type=Path)
    ap.add_argument("--report", required=True, type=Path)
    args = ap.parse_args()
    sys.path.insert(0, str(args.deps))
    from elftools.elf.elffile import ELFFile
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE,
                         UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR,
                                   UC_ARM_REG_PC, UC_ARM_REG_CPSR,
                                   UC_CPU_ARM_926)
    from phoenand import Geometry, VirtualNand
    from phoenand.protocol import decode_request
    f = args.elf.open("rb")
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_ARM" and elf.little_endian
    symbols = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}
    code_segments = [(s["p_vaddr"], s.data()) for s in elf.iter_segments()
                     if s["p_type"] == "PT_LOAD" and s["p_filesz"]]
    f.close()
    checks, accesses = [], []
    instruction_count = 0
    with tempfile.TemporaryDirectory() as td:
        db = VirtualNand(Path(td) / "virtual.sqlite", geometry=Geometry(blocks=4),
                         max_live_pages=256, create=True)
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(0x10000000, 0x10000)
        for address, data in code_segments:
            assert 0x10000000 <= address < address + len(data) <= 0x10010000
            uc.mem_write(address, data)
        uc.mem_protect(0x10000000, 0x10000, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_map(0x20000000, 0x1000)
        uc.mem_write(0x20000000, bytes.fromhex("1eff2fe1"))  # bx lr
        uc.mem_map(0x21000000, 0x1000)
        uc.mem_map(0x30000000, 0x10000)
        uc.mem_map(0x31000000, 0x10000)
        state = {"ticket": bytes.fromhex("aabbccddeeff11223344556677889900"),
                 "transport_calls": 0, "mode": "normal", "lost": False,
                 "last_request": None, "fail": None}

        def word(address):
            return struct.unpack("<I", uc.mem_read(address, 4))[0]

        def hook(uc, address, size, _):
            nonlocal instruction_count
            instruction_count += 1
            if address != 0x20000000:
                return
            state["transport_calls"] += 1
            reqaddr, reqbytes, replyaddr = [uc.reg_read(r) for r in
                                          (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            sp = uc.reg_read(UC_ARM_REG_SP)
            capacity, outlen = word(sp), word(sp + 4)
            try:
                assert reqbytes <= 2192 and capacity == 2192
                raw = bytes(uc.mem_read(reqaddr, reqbytes))
                decode_request(raw)
                state["last_request"] = raw
                if state["mode"] == "offline":
                    uc.reg_write(UC_ARM_REG_R0, 0xffffffff)
                    return
                reply = db.exchange(raw, ticket=state["ticket"])
                if state["mode"] == "lose-ack" and not state["lost"]:
                    state["lost"] = True
                    uc.reg_write(UC_ARM_REG_R0, 0xffffffff)
                    return
                if state["mode"] == "corrupt":
                    reply = reply[:-1] + bytes([reply[-1] ^ 1])
                if state["mode"] == "stale-generation":
                    import zlib
                    reply = bytearray(reply)
                    struct.pack_into("<I", reply, 28, 0)
                    struct.pack_into("<I", reply, 52, 0)
                    struct.pack_into("<I", reply, 52, zlib.crc32(reply))
                    reply = bytes(reply)
                uc.mem_write(replyaddr, reply)
                uc.mem_write(outlen, struct.pack("<I", len(reply)))
                uc.reg_write(UC_ARM_REG_R0, 0)
            except BaseException as e:
                state["fail"] = repr(e)
                uc.emu_stop()

        def write_hook(uc, access, address, size, value, _):
            assert (0x30000000 <= address < address + size <= 0x30010000 or
                    0x31000000 <= address < address + size <= 0x31010000), hex(address)
            if len(accesses) < 30:
                accesses.append({"pc": uc.reg_read(UC_ARM_REG_PC), "address": address, "size": size})

        uc.hook_add(UC_HOOK_CODE, hook)
        uc.hook_add(UC_HOOK_MEM_WRITE, write_hook)

        def call(name, *argv):
            uc.reg_write(UC_ARM_REG_CPSR, 0xd3)
            uc.reg_write(UC_ARM_REG_SP, 0x3100ff00)
            uc.reg_write(UC_ARM_REG_LR, 0x21000000)
            for i, value in enumerate(argv):
                if i < 4:
                    uc.reg_write([UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3][i], value)
                else:
                    uc.mem_write(0x3100ff00 + 4 * (i - 4), struct.pack("<I", value))
            uc.emu_start(symbols[name], 0x21000000, count=5000000)
            assert state["fail"] is None, state["fail"]
            assert uc.reg_read(UC_ARM_REG_PC) == 0x21000000, (name, hex(uc.reg_read(UC_ARM_REG_PC)))
            return struct.unpack("<i", struct.pack("<I", uc.reg_read(UC_ARM_REG_R0)))[0]

        def check(label, condition):
            assert condition, label
            checks.append(label)

        ctx, input_buf, output_buf, ticket_buf, image_buf = 0x30000000, 0x30005000, 0x30004000, 0x30006000, 0x30006100
        uc.mem_write(image_buf, bytes.fromhex(db.image_uuid))
        uc.mem_write(ticket_buf, state["ticket"])
        check("init actual ARM926 code", call("pnv_init", ctx, 0x20000000, 0, ticket_buf, image_buf, 1, 0, 256) == 0)
        payload = bytes((i * 61 + (i >> 8) * 19) & 255 for i in range(2112))
        uc.mem_write(input_buf, payload)
        check("full main+OOB program durable ACK", call("pnv_program", ctx, 5, 0, input_buf, len(payload)) == 0)
        check("read back actual stored bytes", call("pnv_read", ctx, 5, 0, output_buf, 2112) == 0
              and bytes(uc.mem_read(output_buf, 2112)) == payload)
        state["mode"] = "lose-ack"
        uc.mem_write(input_buf, b"\x00\x55\x12")
        before = state["transport_calls"]
        check("lost ACK same-sequence retry", call("pnv_program", ctx, 6, 2048, input_buf, 3) == 0
              and state["transport_calls"] == before + 2 and db.generation == 2)
        check("retry consumed one NAND program", db.db.execute("SELECT programs FROM pages WHERE page=6").fetchone() == (1,))
        state["mode"] = "normal"
        check("reset preserves data", call("pnv_reset", ctx) == 0 and db.read(6, 2048, 3) == b"\x00\x55\x12")
        check("flush confirmed", call("pnv_sync", ctx) == 0)
        check("whole block erase", call("pnv_erase", ctx, 0) == 0 and db.read(5) == b"\xff" * 2112)
        before = state["transport_calls"]
        check("bounds rejected without transport", call("pnv_program", ctx, 65536, 0, input_buf, 3) == -3
              and state["transport_calls"] == before)
        for _ in range(4):
            check("partial program admitted", call("pnv_program", ctx, 7, 0, input_buf, 1) == 0)
        check("backend failure propagated", call("pnv_program", ctx, 7, 0, input_buf, 1) == -1)
        state["mode"] = "corrupt"
        uc.mem_write(output_buf, b"UNTOUCHED")
        check("corrupt response closes client", call("pnv_read", ctx, 7, 0, output_buf, 9) == -4)
        check("corrupt response not copied out", bytes(uc.mem_read(output_buf, 9)) == b"UNTOUCHED")
        before = state["transport_calls"]
        check("closed client has no fallback", call("pnv_erase", ctx, 0) == -5 and state["transport_calls"] == before)

        # New controller requires explicit session binding, never silently
        # reconnects after a failed response.
        state["ticket"] = bytes.fromhex("1100aabbccddeeff2233445566778899")
        uc.mem_write(ticket_buf, state["ticket"])
        state["mode"] = "stale-generation"
        check("explicit new session", call("pnv_init", ctx, 0x20000000, 0, ticket_buf, image_buf, 1, db.generation, 256) == 0)
        check("stale durable generation closes", call("pnv_status", ctx) == -4)
        state["ticket"] = bytes.fromhex("2200aabbccddeeff1133445566778899")
        uc.mem_write(ticket_buf, state["ticket"])
        state["mode"] = "offline"
        call("pnv_init", ctx, 0x20000000, 0, ticket_buf, image_buf, 1, db.generation, 256)
        before = state["transport_calls"]
        check("offline bounded retry then closed", call("pnv_status", ctx) == -2
              and state["transport_calls"] == before + 2 and call("pnv_status", ctx) == -5)
        db.close()

    report = {"schema": "pnv-arm926-component-verification/1", "status": "PASS",
              "elf": {"path": str(args.elf), "sha256": hashlib.sha256(args.elf.read_bytes()).hexdigest()},
              "checks": checks, "check_count": len(checks), "instructions": instruction_count,
              "transport_calls": state["transport_calls"], "bounded_write_sample": accesses,
              "all_observed_ARM_writes_within_client_buffers_or_stack": True,
              "physical_nand_mmio_mapped": False, "complete_OS_executed": False,
              "native_USB_transport_implemented": False, "hardware_qualified": False,
              "source_hashes": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in (
                  Path(__file__), Path(__file__).resolve().parents[1] / "host/phoenand/store.py",
                  Path(__file__).resolve().parents[1] / "host/phoenand/protocol.py")}}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("status", "check_count", "instructions", "hardware_qualified")}))


if __name__ == "__main__":
    main()
