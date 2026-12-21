# Bounded PNCZ decoder

The standalone target reads one in-memory PNCZ v1 container. It neither starts an OS nor writes to flash. A successful decode establishes byte integrity only. Callers must select the appropriate board and OS profile.

## Memory contract

```c
int pncp_decode(const void *src, uint32_t src_bytes, void *dst, uint32_t dst_capacity);
```

The complete container fits inside [0x11900000, 0x12000000) and occupies less than 7 MiB. Output begins at 0x10000000 and ends strictly below 0x11800000. The output buffer doubles as LZMA history. The linker reserves 8 KiB of stack. The model field selects a 32 or 64 MiB layout.

PN_LZMA_LINEAR assumes one full, growing output dictionary. Do not use this mode with a wrapping dictionary. A match can refer to bytes produced by that same match. The ARM926 path copies forward, including at distance four, and expands distance-one runs without reading ahead.

## Container

A 128-byte little-endian header records the version, flags, lengths, placement, checksums and model. The standalone decoder checks CRC and SHA-256 for the packed and decoded data. The paired launcher compares the complete header with a build-generated copy and verifies both SHA-256 digests. A failed decode or failed output digest clears the declared output. Keep the source and destination separate.

| Flags at offset 8 | Body after header |
| --- | --- |
| 0 | One LZMA-alone stream |
| 1 | Stream, zero padding to word alignment, direct page records, then the stream length |
| 3 | Same as 1 with an ARM branch filter on the compressed part |

Each direct page record contains a four-byte destination offset followed by 4096 bytes. Offsets must be page aligned, strictly increasing and in bounds. The decoder reverses the ARM filter before copying the pages. The packed digest covers the entire body. The output digest covers the final image.

[Standalone build and synthetic tests](../../../../../docs/development/quality.md) · [Host packer](../tools/compressed_payload.py) · [Licenses](LICENSES.md)
