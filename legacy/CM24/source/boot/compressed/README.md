# Bounded LZMA image component

This component implements byte decoding only. It has no device I/O, NAND code,
privilege changes, interrupt changes, MMIO, jump, or image-execution operation.
`pncp_decode()` returning zero verifies decoded bytes; it does not establish that
those bytes are suitable for a physical device. The caller must match the model
field to an independently established target identity before using the result.

The code uses the unmodified ANSI-C LZMA decoder and SHA-256 streaming ABI from
Igor Pavlov's official `ip7z/7zip` repository, version 26.06, commit
`d3296e39e1f1f92c7b41c0c3848e65640428d42d`. Each selected upstream file declares
public domain; `SOURCE-PROVENANCE.json` pins its Git blob ID and SHA-256. This
selection contains no GPL or LGPL decoder code. The rest of the repository,
including Ndless and other vendors, retains its own licenses. See
`LICENSES.md` for the precise scope.

The ARM build uses the OpenSSL 3.0.13 integer SHA-256 compression routine through
the project-owned streaming adapter. Its Apache-2.0 text, notices and exact
import provenance are under `vendor/openssl/`. CRC uses slicing by four, and
copy/fill helpers use bounded aligned word accesses. Full input/output hashes,
length checks and failure handling remain in place.

## Memory and API

```c
int pncp_decode(const void *src, uint32_t src_bytes,
                void *dst, uint32_t dst_capacity);
```

The complete input container must occupy fewer than 7 MiB and be wholly inside
`[0x11900000, 0x12000000)`. The destination must be `0x10000000`; its declared
end must be strictly below `0x11800000`. Input and output therefore cannot
overlap. No second image buffer is used: SDK `LzmaDecode()` uses the final
destination as its dictionary. The stream has a fixed 8 MiB lookback dictionary;
the history is read directly from already produced output.

The earlier bytewise-C ARM926 build had 13,056 text/rodata bytes and 16,260 BSS bytes.
The BSS includes exactly 16,256 bytes of 16-bit LZMA probabilities and a four-byte
allocation flag. There is no general allocator. The linker reserves 8 KiB of
stack, yielding 37,508 bytes for component plus stack. The complete stage26
Unicorn run touched 768 stack bytes. These results leave room within either
128 KiB SRAM or an independently linked 64 KiB window. This component's sample
linker places it at `0xA4000000`; callers can link the objects elsewhere in SRAM.
No assumption about the safety of that placement in a running OS is made here.
Those historical sizes and stack observations are not measurements of the
current fast primitives; the build prints current linked sizes and retains
the same stack reservation and linker bound.

The component is **not reentrant**. Inputs must remain stable during a call.
Early format, target-contract and input-checksum rejections leave the output
untouched. A decoder or output-checksum failure clears the bounded declared
output and returns a nonzero error. The caller must never execute output from
a failed call. Bounds/CRC/SHA checks do not provide cryptographic authenticity:
the container is not signed, and its target field is a declaration.

## PNCZ v1 format

All integers are little endian. The 128-byte header is followed by exactly one
LZMA-alone stream, with no trailing members or bytes.

| Offset | Size | Field / accepted value |
|---:|---:|---|
| 0 | 4 | ASCII `PNCZ` |
| 4 | 2 | Version `1` |
| 6 | 2 | Header bytes `128` |
| 8 | 4 | Flags `0` |
| 12 | 4 | LZMA-alone byte length |
| 16 | 4 | Exact decoded byte length |
| 20 | 4 | Load address `0x10000000` |
| 24 | 4 | Entry offset `0` |
| 28 | 4 | Dictionary size `0x00800000` |
| 32 | 4 | Decoded IEEE CRC-32 |
| 36 | 4 | LZMA-alone IEEE CRC-32 |
| 40 | 32 | Decoded SHA-256 |
| 72 | 32 | LZMA-alone SHA-256 |
| 104 | 4 | Header IEEE CRC-32, with this field zeroed |
| 108 | 4 | Model mask: CX `1` or CM `2`; no combined mask |
| 112 | 4 | Stack declaration: CX `0x14000000`, CM `0x12000000` |
| 116 | 4 | Entry address `0x10000000` |
| 120 | 4 | Minimum RAM: CX `0x04000000`, CM `0x02000000` |
| 124 | 4 | Reserved `0` |

The LZMA-alone properties are fixed to `5d 00 00 80 00` (`lc=3`, `lp=0`,
`pb=2`, 8 MiB dictionary). Its 64-bit size must match the header exactly; an
unknown size is rejected. An explicit end marker, exact input consumption and
exact output length are all required. Unsupported properties cannot increase
the fixed probability allocation. A decoded-image hash is checked independently
of the compressed-data hash.

## Build, pack, and test

From the repository root, the source-only ARM component can be built with an
installed cross compiler. The optional bounded instruction-level checks need
Unicorn and pyelftools; they use synthetic bytes and no firmware or OS image.

```sh
make -C legacy/CM24/source/boot/compressed TOOLCHAIN="$ARM_PREFIX"
python3 tools/test_boot_sha256_arm.py --repo . --compiler "$ARM_CC" --output build/sha-component
python3 tools/test_boot_crc32_arm.py --repo . --compiler "$ARM_CC" --output build/crc-component
```

The following historical packaging commands are relative to `legacy/CM24/source`:

```sh
make -C boot/compressed
python3 boot/tools/compressed_payload.py pack \
  build/ndless-stage26-cm/payload.npb.tns \
  --output build/ndless-stage26-cm/image.pncz
python3 boot/tools/compressed_payload.py verify build/ndless-stage26-cm/image.pncz
python3 -m pytest -q boot/tests/test_compressed_payload.py
```

NPB1 is preferred. The tool validates the entire NPB1 header and CRCs, then
preserves the supported model/load/entry/stack/minimum-memory fields. Combined
models, nonzero r0-r3, or other unrepresented contracts are rejected. Raw input
requires an explicit `--model cm` or `--model cx`; the tool never infers a target
from raw bytes. It does not certify CAS versus non-CAS hardware identity.

The measured stage26 CM raw image is 22,228,992 bytes; its PNCZ container is
6,485,541 bytes, leaving 854,491 bytes in the dedicated input window. Its output
end is `0x11533000`. The host liblzma decoder and the compiled decoder running
on Unicorn's ARM926 CPU both reproduced every byte of that image. Logs, JUnit,
sizes and hashes are in `runs/20261204-compressed-component/`. The prior ordinary
442-test regression report is unchanged and does not cover this new component.
