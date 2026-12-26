# Late CX power and display observations

The standalone Zehn application runs on a first-generation CX non-CAS with stock OS 4.5.0.1180. Run it once after disconnecting USB. Optionally run it again a few seconds after attaching USB. Each run saves a short text report under the first free name from read01.tns to read99.tns in its own folder. Existing files are left alone.

The reader observes existing BattMon filters, ADC calibration, charge state numbers, masked GPIO5 bits, panel selection and brightness. It does not ask for a conversion, send SPI commands, touch the USB core, or change power or charger settings. Its only file output is the report. Normal stock OS file operations can update the filesystem. The report contains no memory dump, machine identifier or document data.

## Build and tests

Use GNU Arm Embedded, Python 3 and the files in this directory. The tests additionally use Python Unicorn 2.1, a C compiler and a local RAM dump from the initialized original CX model. Keep that input private.

```sh
sh build.sh sense.tns
python3 test_sense.py sense.tns "$CX_RAM"
python3 test_stock.py "$CX_RAM"
python3 test_events.py "$CX_RAM"
python3 test_handoff.py "$CX_RAM" "$UNPLUGGED_REPORT" "$USB_REPORT"
```

The executable test uses a read-only mapping of the original fields, simulated GPIO and brightness registers and a simulated Ndless file API. It exercises successful saves, existing filenames, partial availability, failed output, access errors and an unrecognized OS. The comparison test executes original ARM arithmetic with modeled ADC input and simulated timer, logging, event and lock calls. Neither test requires a physical NAND image.

## Integrating the monitor

* Stock stage. Call `cx_read_stock` and `cx_read_levels` before handing over memory. The profile selects the ABI by stock OS signature. Take the actual calibration, threshold tables and five filter states with the handoff. The active channel 3 reference may differ from the nominal value. A panel kind of zero includes the original driver's fallback.
* Runtime. The monitor is pure C and needs the platform's memcpy and compiler division support. It handles late boards with the 0x80 capability and rechargeable pack. Reduce each channel using `cx_adc_reduce`, update the reference with `cx_reference` and use `cx_sample_mv` for each of two measurements. ADC3 raw reference is needed only when the first nominal system reading is at or below 3400 mV. The cadence and ADC conversion owner are separate from this code.
* The original charge mode table selects the held pack voltage for modes 2 through 6. The stock mode and source fields are state numbers. They do not establish cable presence or charge current. GPIO5 values are masked to bits 3 through 5. The original charge state machine, monitor timers and controller outputs must remain under one owner.
* `cx_update` uses the two measurements, rejects differences above 49 mV on the two components and VSYS, then updates all five filters together. When needed, pass two separately measured ADC6 values for the low-voltage decision. The event mask and notification request are outputs for the power manager. The function never changes hardware. Missing inputs and unstable samples leave the previous state untouched.

## Runtime handoff

Use the captured structure directly. The functions in handoff.c only return values and requests for the serialized power owner. They issue no physical writes.

- `cx_power_status` reads the battery band and filtered pack voltage from filter 4. It follows the original BattMon decision for the current supply using instantaneous measurements and power flags. A first-generation CX can show a rail above 4.7 V while the pack stays around 4.1 V. The rail is unsuitable for the battery gauge. The native band value zero is the highest band. It does not measure the remaining percentage.
- `cx_charge_check` updates the held pack reading when the charger evaluates its inputs. Modes 0, 1 and 7 use the latest filtered pack reading. Modes 2 to 5 preserve it. Mode 6 takes a new ADC0 reading before the next holding period. The owner supplies ADC5 and, where required, ADC6 and the extra source condition. The returned event belongs to the charge state machine. No power event or register change is performed by this function.
- `cx_light` uses the panel kind and profile captured from the running OS. Dimming temporarily requests the native low endpoint. Restore requests the pre-dim duty. On the tested first-generation CX the selected profile is 1 with duty range 286 to 511, midpoint 386 and step 25. The model may instead start with profile 0, midpoint 362 and step 20. Do not select by case revision or assume a fixed midpoint.

Two handheld reports from opposite sides of a USB connection agreed with both the original supply function and the held-reading selector in the ARM model. GPIO5 input mirrored the masked output in both reports. Neither the observed bit pattern nor a charge mode is a reliable measure of charge current. The local handoff test replays the report fields, then uses simulated ADC channels for the charger test and a mapped PWM register for brightness.

The simulated original OS reaches the same decision for the test inputs, including the 60th consecutive low observation. Actual charger control, shutdown, sleep and wake remain hardware integration work.
