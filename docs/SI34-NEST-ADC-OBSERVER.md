# Native Nest observation on the separate ADC model

`tools/observe_si34_nest_adc_endpoint.py` is a read-only entry point for completed
PN0506 `si34-cm-adc-segment/1` results. It calls the frozen ADC reader directly;
it neither converts a snapshot nor presents ADC state as PN0306. The original
ordinary v3 reader and Nest observer remain unchanged.

The ADC reader checks the actual model/source pins, snapshot format and complete
device suffix, Boot1, CPU state, RAM/SRAM, cumulative NAND delta, and current
read-only materialized media. The new entry point requires that provenance and
its RAM digest. For continuations it also rechecks the exact parent result and
plan, the parent snapshot bytes, the model/Boot1/time/build identity, and the
child's exact snapshot/media pair recorded at execution. Historical parent media
caches are explicitly **not** claimed to have been reread by this observer.

Only after those checks does it reuse the existing `inspect_memory` receipt
decoder, including runtime mapping, original project ELF/RX/ABI, Boot/Nest hooks,
authority, and owned-object checks. A changed reader or decoder requires review
of a new observer version. There is no option to accept unknown source identity.

```sh
python3 tools/observe_si34_nest_adc_endpoint.py \
  --run /authorized/adc-modern-Home/RESULT.json \
  --runtime /authorized/current-candidate/runtime.json \
  --output /authorized/reports/nest-adc.json
```

The report describes the last recorded native call. A snapshot cannot authorize
new transactions or prove sample freshness. To establish a low/critical refusal,
compare an actual new adapter attempt and original-driver conversion counters
with the controlled ADC input, the transfer outcome, resource release, and the
ordinary visible UI. An existing empty queue may produce no fresh poll. VBUS
does not override power refusal; sources remain retained. This observer grants
no whole-system, durability, or physical-device qualification.

The standard-library tests cover synthetic contract and negative controls only.
They contain no firmware and do not constitute native execution evidence.
