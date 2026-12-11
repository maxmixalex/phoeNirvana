void pn_schedule_second(void);
void pn_schedule_reset(void);
void pn_schedule_event(int);
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "emu.h"
#include "schedule.h"

sched_state sched;

static inline uint32_t muldiv(uint32_t a, uint32_t b, uint32_t c) {
#if defined(__i386__) || defined(__x86_64__)
    __asm__ ("mull %1; divl %2" : "+a" (a) : "m" (b), "m" (c) : "edx");
    return a;
#else
    uint64_t d = a;
    d *= b;
    return d / c;
#endif
}

void sched_reset(void) {
    pn_schedule_reset();
    const uint32_t def_rates[] = { 0, 0, 0, 27000000, 12000000, 32768 };
    memcpy(sched.clock_rates, def_rates, sizeof(def_rates));
    memset(sched.items, 0, sizeof sched.items);
}

void event_repeat(int index, uint32_t ticks) {
    struct sched_item *item = &sched.items[index];

    uint32_t prev = item->tick;
    item->second = ticks / sched.clock_rates[item->clock];
    item->tick = ticks % sched.clock_rates[item->clock];
    if (prev >= sched.clock_rates[item->clock] - item->tick) {
        item->second++;
        item->tick -= sched.clock_rates[item->clock];
    }
    item->tick += prev;

    item->cputick = muldiv(item->tick, sched.clock_rates[CLOCK_CPU], sched.clock_rates[item->clock]);
}

void sched_update_next_event(uint32_t cputick) {
    sched.next_cputick = sched.clock_rates[CLOCK_CPU];
    sched.next_index = -1;
    for (int i = 0; i < SCHED_NUM_ITEMS; i++) {
        struct sched_item *item = &sched.items[i];
        if (item->proc != NULL && item->second == 0 && item->cputick < sched.next_cputick) {
            sched.next_cputick = item->cputick;
            sched.next_index = i;
        }
    }
    //printf("Next event: (%8d,%d)\n", next_cputick, next_index);
    cycle_count_delta = cputick - sched.next_cputick;
}

uint32_t sched_process_pending_events() {
    uint32_t cputick = sched.next_cputick + cycle_count_delta;
    while (cputick >= sched.next_cputick) {
        if (sched.next_index < 0) {
            //printf("[%8d] New second\n", cputick);
            int i;
            for (i = 0; i < SCHED_NUM_ITEMS; i++) {
                if (sched.items[i].second >= 0)
                    sched.items[i].second--;
            }
            pn_schedule_second();
            cputick -= sched.clock_rates[CLOCK_CPU];
        } else {
            //printf("[%8d/%8d] Event %d\n", cputick, next_cputick, next_index);
            sched.items[sched.next_index].second = -1;
            pn_schedule_event(sched.next_index);
            sched.items[sched.next_index].proc(sched.next_index);
        }
        sched_update_next_event(cputick);
    }
    return cputick;
}

void event_clear(int index) {
    uint32_t cputick = sched_process_pending_events();

    sched.items[index].second = -1;

    sched_update_next_event(cputick);
}
void event_set(int index, int ticks) {
    uint32_t cputick = sched_process_pending_events();

    struct sched_item *item = &sched.items[index];
    item->tick = muldiv(cputick, sched.clock_rates[item->clock], sched.clock_rates[CLOCK_CPU]);
    event_repeat(index, ticks);

    sched_update_next_event(cputick);
}

uint32_t event_ticks_remaining(int index) {
    uint32_t cputick = sched_process_pending_events();

    struct sched_item *item = &sched.items[index];
    return item->second * sched.clock_rates[item->clock]
            + item->tick - muldiv(cputick, sched.clock_rates[item->clock], sched.clock_rates[CLOCK_CPU]);
}

void sched_set_clocks(int count, uint32_t *new_rates) {
    uint32_t cputick = sched_process_pending_events();

    uint32_t remaining[SCHED_NUM_ITEMS];
    int i;
    for (i = 0; i < SCHED_NUM_ITEMS; i++) {
        struct sched_item *item = &sched.items[i];
        if (item->second >= 0)
            remaining[i] = event_ticks_remaining(i);
    }
    cputick = muldiv(cputick, new_rates[CLOCK_CPU], sched.clock_rates[CLOCK_CPU]);
    memcpy(sched.clock_rates, new_rates, sizeof(uint32_t) * count);
    for (i = 0; i < SCHED_NUM_ITEMS; i++) {
        struct sched_item *item = &sched.items[i];
        if (item->second >= 0) {
            item->tick = muldiv(cputick, sched.clock_rates[item->clock], sched.clock_rates[CLOCK_CPU]);
            event_repeat(i, remaining[i]);
        }
    }

    sched_update_next_event(cputick);
}

bool sched_resume(const emu_snapshot *snapshot)
{
    struct sched_state new_sched;
    if(!snapshot_read(snapshot, &new_sched, sizeof(new_sched)))
        return false;

    // sched_item::proc is a function pointer.
    // Obviously, it's not possible to just save and restore that one,
    // so we use the already initialized sched_state as source
    // for the proper proc values.
    for(int i = 0; i < SCHED_NUM_ITEMS; ++i)
    {
        if(new_sched.items[i].proc && !sched.items[i].proc)
            return false; // proc was set, but we don't have it

        new_sched.items[i].proc = sched.items[i].proc;
    }

    sched = new_sched;

    return true;
}

bool sched_suspend(emu_snapshot *snapshot)
{
    return snapshot_write(snapshot, &sched, sizeof(sched));
}

/* State/phase persistence only. Never runs events or supplies a missing phase. */
static bool pn_phase_is_known;
static unsigned pn_phase_source;
bool pn_phase_known(void) { return pn_phase_is_known; }
unsigned pn_phase_origin(void) { return pn_phase_source; }
static bool pn_phase_numeric(int delta, uint32_t *ticks) {
    const int64_t phase = (int64_t)sched.next_cputick + (int64_t)delta;
    if (!sched.clock_rates[CLOCK_CPU] || sched.next_cputick > sched.clock_rates[CLOCK_CPU] ||
        sched.next_index < -1 || sched.next_index >= SCHED_NUM_ITEMS ||
        phase < 0 || phase > UINT32_MAX) return false;
    *ticks = (uint32_t)phase;
    return true;
}
bool pn_phase_clock(uint32_t *ticks, uint64_t *nanoseconds) {
    if (!pn_phase_is_known || !pn_phase_numeric(cycle_count_delta, ticks)) return false;
    *nanoseconds = (uint64_t)*ticks * 1000000000ull / sched.clock_rates[CLOCK_CPU];
    return true;
}
void pn_phase_reset(void) {
    /* Called only after true cold initialization or emu_reset, not memory_resume. */
    sched_update_next_event(0);
    pn_phase_is_known = true;
    pn_phase_source = 1;
}
bool pn_phase_require_known(void) {
    uint32_t ticks; uint64_t ns;
    if (!pn_phase_clock(&ticks, &ns)) {
        pn_phase_fault(pn_phase_is_known ? "invalid-scheduler-phase" : "unknown-scheduler-phase-from-legacy-snapshot");
        return false;
    }
    /* In particular, leave pending events and a positive delta untouched. */
    return true;
}
bool pn_phase_elapsed(uint64_t seconds, uint64_t reset_fraction,
                      uint64_t current_phase, uint64_t initial_phase, uint64_t *out) {
    const __int128 elapsed = (__int128)seconds * 1000000000ull +
                             (__int128)reset_fraction + (__int128)current_phase - (__int128)initial_phase;
    if (elapsed < 0 || elapsed > UINT64_MAX) return false;
    *out = (uint64_t)elapsed;
    return true;
}
static uint32_t pn_phase_get_le(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void pn_phase_put_le(uint8_t *p, uint32_t value) {
    for (unsigned i=0;i<4;++i) p[i]=value>>(8*i);
}
bool pn_phase_suspend(emu_snapshot *snapshot) {
    _Static_assert(sizeof cycle_count_delta == 4, "Snapshot delta requires signed32 host int");
    uint32_t words[16] = {0x48504e50u, 1, 64, pn_phase_is_known ? 1u : 0u};
    if (pn_phase_is_known) {
        uint32_t tick; uint64_t ns;
        if (!pn_phase_clock(&tick, &ns)) return false;
        memcpy(words+4,&cycle_count_delta,4);
        words[5]=tick; words[6]=sched.next_cputick;
        memcpy(words+7,&sched.next_index,4);
        words[8]=sched.clock_rates[CLOCK_CPU];
    }
    uint8_t data[64];
    for (unsigned i=0;i<16;++i) pn_phase_put_le(data+4*i,words[i]);
    return snapshot_write(snapshot,data,sizeof data);
}
bool pn_phase_resume(const emu_snapshot *snapshot) {
    if (snapshot->header.version == 3 || snapshot->header.version == 0x504e0001u ||
        snapshot->header.version == 0x504e0002u || snapshot->header.version == 0x504e0003u ||
        snapshot->header.version == 0x504e0004u) {
        pn_phase_is_known=false; pn_phase_source=0;
        return true; /* Observation permitted; execution must reject. */
    }
    if (snapshot->header.version != PN_PHASE_SNAPSHOT_VER) return false;
    uint8_t data[64];uint32_t words[16];
    if (!snapshot_read(snapshot,data,sizeof data)) return false;
    for(unsigned i=0;i<16;++i) words[i]=pn_phase_get_le(data+4*i);
    if(words[0]!=0x48504e50u || words[1]!=1 || words[2]!=64 || words[3]>1) return false;
    for(unsigned i=9;i<16;++i) if(words[i]) return false;
    int delta=0,index=0;uint32_t tick=0;
    if(words[3]) {
        memcpy(&delta,words+4,4);memcpy(&index,words+7,4);
        if(words[6]!=sched.next_cputick || index!=sched.next_index ||
           words[8]!=sched.clock_rates[CLOCK_CPU] || !pn_phase_numeric(delta,&tick) || tick!=words[5]) return false;
    } else {
        for(unsigned i=4;i<9;++i) if(words[i]) return false;
    }
    if(words[3]) cycle_count_delta=delta;
    pn_phase_is_known=words[3]!=0;pn_phase_source=words[3]?2:0;
    return true;
}
