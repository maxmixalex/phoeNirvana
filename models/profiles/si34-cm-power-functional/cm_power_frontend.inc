/* Observation only; never supplies a guest register or clears a pending IRQ. */
static uint64_t pn_cm_power_faults,pn_cm_otg_reads;
extern "C" void pn_cm_power_fault(const char *reason,uint32_t address,uint32_t value,int writing) {
    ++pn_cm_power_faults;++bad_count;
    if(trace_file)fprintf(trace_file,"{\"kind\":\"cm-power-model-fault\",\"reason\":\"%s\",\"step\":%" PRIu64
        ",\"pc\":%u,\"address\":%u,\"value\":%u,\"write\":%s,\"read_value_valid\":false}\n",
        reason,steps,current_pc,address,value,writing?"true":"false");
    stop_reason="cm-power-model-fault";exiting=true;return_to_loop();
}
extern "C" void pn_cm_otg_retained_read(uint32_t address,uint32_t value,uint32_t missing) {
    ++pn_cm_otg_reads;
    if(trace_file && pn_cm_otg_reads<=64)fprintf(trace_file,
        "{\"kind\":\"cm-otg-status-domain-read\",\"step\":%" PRIu64 ",\"pc\":%u,\"address\":%u,\"value\":%u,\"missing_engine_gates\":%u,\"physical_domain_inferred\":true}\n",
        steps,current_pc,address,value,missing);
}
extern "C" void pn_cm_sleep_event(const char *event,uint32_t reason,uint32_t mask) {
    if(trace_file)fprintf(trace_file,"{\"kind\":\"cm-low-power\",\"event\":\"%s\",\"step\":%" PRIu64
        ",\"pc\":%u,\"reason\":%u,\"wake_mask\":%u,\"ON_wake_bit_inferred\":true}\n",
        event,steps,current_pc,reason,mask);
}
static void pn_cm_power_summary(FILE *out) {
    const pn_cm_dma_state *d=pn_cm_dma_observe();
    const pn_cm_sleep_state *s=pn_cm_sleep_observe();
    fprintf(out,",\"cm_power_functional\":{\"profile\":\"si34-cm-power-functional-v2\",\"faults\":%" PRIu64
        ",\"OTG_status_reads_while_engine_gated\":%" PRIu64 ",\"DMA_known\":%u,\"DMA_enabled\":%u,\"DMA_global\":%u,\"DMA_raw_terminal\":%u,\"DMA_raw_error\":%u,\"DMA_transfers\":%u,\"DMA_bytes\":%u,\"physical_device_identity_proven\":false,\"integration_inferred_from_stock_order\":true,\"DMA_contract\":\"two-channel-PL08x-style-polled-memory-copy\",\"unsupported\":\"DMA IRQ/peripheral/LLI/endian/PID, physical timing/cache coherency, B4 gated OTG, RTC/USB deep wake, physical oscillator and power timing\",\"sleep_armed\":%u,\"wake_pending\":%u,\"wake_reason\":%u,\"sleep_entries\":%u,\"ON_wakes\":%u,\"masked_ON_edges\":%u,\"snapshot_outer_version\":%u}",
        pn_cm_power_faults,pn_cm_otg_reads,d->known,pn_cm_dma_enabled(),d->configuration,
        d->raw_terminal,d->raw_error,d->transfers,d->bytes,s->armed,s->wake_pending,s->reason,
        s->entries,s->wakes,s->masked_on,0x504e0306u);
}
