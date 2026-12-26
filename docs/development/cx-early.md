# CX first-generation startup and battery input

`tools/cx_guest/early.py` selects 6.4.0.74 non-CAS driver entry points.
The model bootstrap initializes SDRAM geometry and the PL111 for a bare
CX model. A device launcher must inherit these settings from the stock
system and must never execute `cx_model_entry.S`.

The clock queries read the applied PMU divider. A CPU copy service replaces
the unavailable DMA engine and releases its channel before invoking the
completion routine. An unsuccessful GPIO read now reaches the WLAN client
as an error. A read failure previously looked like an active-low attachment.

The 6.4 battery monitor receives fresh samples through the class 4 driver.
Call `cx_capture_adc` while the first-generation stock OS still owns RAM.
Only the board capabilities and ADC scales cross this boundary. Never ship
a calibration captured on another device. In the model, `adc(work, out, live)`
runs the same capture code on an initialized first-generation RAM image.

Each measurement drops the highest and lowest of ten conversions. VSYS at
or below 3400 mV triggers a reference reading on ADC3 and a new VSYS sample.
Unavailable inputs and conversion timeouts return an error. The guest keeps
its own battery thresholds and low-power handling. Command 1006 is unsupported.
These tests do not exercise a physical charger or validate suspend and resume.

Run from the repository root with GNU Arm Embedded and Unicorn 2.1.
`WORK` contains the private 6.4 entry file. `CX_STOCK_RAM` is the initialized
stock model RAM.

```sh
export PYTHONPATH=tools:host
python3 -m cx_guest.check_early "$WORK"
python3 -m cx_guest.check_adc "$WORK" "$CX_STOCK_RAM"
```
