# CM-C CAS native battery gate

The optional `src/power/cm24_native_battery.c` adapter is limited to the exact
CM-C CAS32 runtime carrying the original OS 6.4.0.74 CM24 driver. It supplies
`pnnest_cm24_power_poll()` to the separate Nest module. It does not change the
8 KiB r5 power component, implement a battery driver, estimate a percentage,
or use VBUS presence as permission to write.

Each poll checks the observed ASIC identity, registered class 4 descriptor,
command object, ready state and original command/ADC instruction CRCs. It
obtains the existing native voltage semaphore with `NU_NO_SUSPEND`, submits
native command `0x3ea` for abstract channel 1, and releases that semaphore.
The existing driver maps channel 1 to physical ADC0, performs ten conversions,
discards the highest and lowest readings, averages the remaining eight, and
uses its existing calibration. The adapter requires successful dispatch and
operation status, exactly ten new successful conversions, unchanged native
error count, the expected channel mapping, and matching calibrated results.
A previous successful poll never grants permission for a later poll.

The original convenience voltage getter ignores command failure. The adapter
therefore uses the registered native command path and checks both statuses.
It does not initialize or fabricate the device. An absent cache or a device
that is not ready stops the operation; ordinary startup timing still needs
whole-module verification.

| Verified observation | Policy state | Nest return |
|---|---|---:|
| Below 3400 mV | Critical | 4, low battery |
| Below 3650 mV; or native low flag; or complete native filter with index at least 4 | Low | 4, low battery |
| At least 3650 mV with all validation satisfied | Normal | 0 |
| Invalid sample, changed identity/code, failed dispatch, unknown state | Unknown | 4, low battery |
| Existing voltage semaphore unavailable | Busy, power unverified | 4, low battery |
| Native semaphore release fails | Unknown ownership | -6102, terminal I/O error |

The threshold policy is conservative storage admission. It is not a battery
capacity model or a claim about physical chemistry. It also refuses a raw
code above 1023, calibrated result above 5000 mV, filter count above 8, or index
above 6. Nest retains its namespace lease while polling; the adapter starts no
thread, waits for no semaphore, and performs no NAND operation.

The volatile receipt records the attempt, state, raw code, calibrated voltage,
native conversion counts and command/semaphore statuses. It is diagnostic
state, not a persistent authorization token. The caller must use the current
return code. A failed poll cannot reuse an earlier successful result.

The retained component test compiles the actual ARM adapter and executes the
original native semaphore, generic dispatch and CM ADC instructions from a
strictly verified ordinary Home endpoint. MMIO ADC behavior comes from the
actual generated model C. ASIC identity and the two PMU gate words are explicit
fixtures; this test does not claim whole-system IRQ delivery or complete PMU
behavior. The test also checks preserved ARM registers, stack and PMU gate
restoration.

A separate UBSan host check passes fourteen admission boundary cases, including
3399/3400 mV, 3649/3650 mV and out-of-range inputs. This classification test
does not simulate successful native driver observations.

Ten ARM/ADC component cases pass: normal 930 yields 3981 mV and permits work; low 800
yields 3428 mV and critical 740 yields 3173 mV, both stopping work; device not
ready, changed native code, semaphore busy, native low flag, native critical
history, invalid ADC conversion and a failing release boundary all stop work.
Only the release failure case substitutes an explicit failing API boundary;
normal cases execute the original release instructions. Fault fixtures are
isolated test RAM/MMIO and do not modify any accepted endpoint.

The optional builder flag remains unqualified for ordinary Nest execution.
Component success does not establish startup timing, complete import/export,
return to stock, physical execution, or sustained behavior under changing
external power. Separate fresh PN0506 whole-system branches must establish
the modern native driver across external normal/low/critical ADC inputs; the
complete module then needs its own ordinary startup and transaction checks.

The related native allocator/SDK probe independently verified 256 KiB,
512 KiB, 768 KiB and 1 MiB allocations through the original allocator and the
retained public SDK malloc/free caller, with payload and pool restoration.
This is an explicit component ABI boundary, not installed Ndless. The
four-context Python component exercised four original 512 KiB arenas and
actual save/switch/restore/GC/free/destructor paths, restoring all original
pool counts. It does not claim four simultaneous UI documents or peak Python
GC capacity. The CM hardware identity remains distinct from upstream-listed
CXII OS 6.4 application targets.
