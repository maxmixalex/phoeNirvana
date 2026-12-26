# CX display handoff

The launcher and SRAM decoder keep the stock TFT powered. The W panel timing is unusual. TIM0 can still encode 320 pixels while TIM1 reports 320 lines and TIM2 reports 240 clocks. Use `pn_lcd_stride` on the live controller. The UI always has 320 × 240 logical pixels.

| Layout | RGB565 index for logical (x, y) |
| --- | --- |
| `PNCX_ROWS` | `320 * y + x` |
| `PNCX_COLUMNS` | `240 * x + y` |
| `PNCX_ROTATED` | `240 * x + 239 - y` |

## Ownership

Build the CX launcher with `--live-display` to select `PN_CX64_LCD`. This switch only selects display code. It leaves the builder's original firmware and storage profiles unchanged.

1. Stock owns the live framebuffer, CLCD timing, PWM and panel bus. During quiesce the CX path leaves the panel powered. It never issues the CM panel shutdown sequence.
2. The decoder draws into a 150 KiB surface at `0x12810000`, between the 40 MiB output and the 16 MiB compressed input window. If the target overlaps the packed source or current scanout, it stages in unused output memory first. Keep the decoder surface reserved through guest startup. No native CM entry is called.
3. The guest LCD dispatcher owns a zeroed `struct pncx_scanout`. At its first complete frame call `pncx_first_frame` with the mapped register block, mapped old surface, new physical base and CPU pointer, RGB565 source, layout and cache flag. Use one CPU mapping per physical surface. A matching source and destination in native order can be the same pointer. Otherwise supply separate full surfaces. The function sets both CLCD bases after drawing and clears stale VCOMP.
4. In the same serialized dispatcher, call `pncx_vcomp` before the usual interrupt acknowledgement. The first compare may be inside the current frame. Only a nonzero return on a later compare transfers the old physical surface back to the allocator. No polling loop or new interrupt mask is required in the adapter.
5. Forward dirty rectangles to `pncx_present` with the complete source surface, and logical cursor positions to `pncx_cursor`. The cursor takes a 32 × 32 MSB-first 2-bit tile or NULL for movement. The guest retains its palette and visibility settings.

These calls require privileged ARM execution for cache operations. The usable guest entry points, its surface order and its allocator ownership must come from the matching guest. The independent ARM test below exercises the interface without patching a guest binary.

## Reproduction

Use GNU Arm Embedded, Python 3, pyelftools and Unicorn. The second test also needs the CX headless harness with HW-W cursor support.

```sh
python3 tools/cx64_raster_handoff.py
python3 tools/cx64_raster_model.py "$HARNESS"
```

The first command accepts a linked SRAM ELF as an optional argument. It covers both scan directions, overlapping input moves and temporary surfaces. The second runs the decoder display callbacks, first-frame transfer, two vertical compares, partial updates and clipped cursor on the model. Supply `--stock-ppm` and `--guest-ppm` for local 320 × 240 P6 captures. The test compares every output pixel for all three source layouts. Captures are replay inputs. The test does not run a guest OS or exercise physical panel power cycling.
