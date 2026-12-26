# NAND sender development

Run `sh build.sh` here with `arm-none-eabi-gcc`, `arm-none-eabi-objcopy`
and Python 3 on PATH. Keep `../page/cx_raw_read.c` next to this project.
No firmware files or Ndless SDK installation are required to build.

| Output | Target | Interface |
| --- | --- | --- |
| `build/nand.tns` | CX non-CAS 4.5.0.1180 | Zehn and Ndless NavNet syscalls |
| `build/nand-cm.tns` | CM-C CAS 3.1.0.392 | PRG and legacy OS NavNet calls |

The CX service IDs were checked against [Ndless r2011](https://github.com/ndless-nspire/Ndless/tree/1db305de8979e2a0d0d04c6f8f354ce6f46e2a7d).
That OS omits slot 271, so the receiver and sender use legacy packets with
up to 254 payload bytes. A disconnected peer can leave a pending read
waiting for about 62 seconds because of the stock OS timeout floor.

The shared reader requests physical pages including spare bytes. Firmware
symbols are isolated in the reader and the CM NavNet adapter. To add a new
system version, match the ABI and confirm its page layout before adding
the associated symbol table. No serial number or board revision is needed.

## Optional local tests

Install Python packages `unicorn` and `pyelftools`. The CX test needs an
initialized stock RAM dump with the corresponding `sram` or `end.snp` beside
it. Each input image has 65,536 physical pages of 2,112 bytes. The final
test also requires Node.js and the receiver's `protocol.js`.

```sh
python3 check_capture.py "$CM_RAM" cm "$CM_IMG" build/nand-cm.elf
python3 check_capture.py "$CX_RAM" cx "$CX_IMG" build/nand.elf --wire build/cx-wire.json
python3 check_packet.py "$CX_RAM" build/cx-wire.json ../web/protocol.js
```

The first two commands execute the sender and stock NAND driver on an
emulated bus with a simulated NavNet peer. The last command compares
frames built by the CX OS with the browser encoder before USB sequence
numbers are assigned. A physical USB transfer still needs testing on a
calculator. Keep images, snapshots and replay files private. A replay
contains raw NAND data.
