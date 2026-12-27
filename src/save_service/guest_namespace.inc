/* SPDX-License-Identifier: MIT
 * Shared namespace owner for publication, Nest, recovery and storage detach.
 * The optional queue and temporary-file imports belong to the publisher.
 */
#include "pn_guest_lifecycle64.h"
#define FN(type, address) ((type)(uintptr_t)(address))
#define CURRENT PNGL_CURRENT
#define EXECUTE PNGL_EXECUTE
#define PROTECT PNGL_PROTECT
#define VFS PNGL_VFS
#define MOUNT PNGL_MOUNT
#define PREEMPT FN(int32_t (*)(uint32_t), PNGL_SET_PREEMPTION)
#define LOGGER PNGL_LOGGER

static uint32_t word(uint32_t a) {
    return *(volatile uint32_t*)(uintptr_t)a;
}
static uint16_t half(uint32_t a) {
    return *(volatile uint16_t*)(uintptr_t)a;
}
static uint8_t byte(uint32_t a) {
    return *(volatile uint8_t*)(uintptr_t)a;
}
static int ram(uint32_t a, uint32_t n) {
    return !(a & 3u) && a >= 0x10000000u && a <= PN_GUEST_RAM_END - n;
}
static uint32_t cpsr(void) {
    uint32_t v;
    __asm__ volatile("mrs %0,cpsr" : "=r"(v));
    return v;
}
static void masks(uint32_t bits) {
    uint32_t v = cpsr();
    v = (v & ~0xc0u) | (bits & 0xc0u);
    __asm__ volatile("msr cpsr_c,%0" ::"r"(v) : "memory");
}
static int sem_idle(uint32_t a) {
    return ram(a, 40) && word(a + 12) == 0x53454d41u && word(a + 24) == 1u && !word(a + 32) &&
           !word(a + 36);
}
static int mutex_idle(uint32_t a) {
    return ram(a, 56) && !word(a + 12) && sem_idle(a + 16);
}
static int mutex_owned(uint32_t a) {
    return ram(a, 56) && word(a + 12) == 1u && word(a + 28) == 0x53454d41u && word(a + 40) == 0u &&
           !word(a + 48) && !word(a + 52);
}
#ifdef PNNS_RECURSIVE_QUEUE
static int mutex_released(uint32_t a) {
    return ram(a, 56) && !word(a + 12) && word(a + 28) == 0x53454d41u && word(a + 40) <= 1u &&
           (!word(a + 40) || (!word(a + 48) && !word(a + 52))) &&
           (!!word(a + 48) == !!word(a + 52));
}
#else
#define mutex_released mutex_idle
#endif
static int vfs_idle(void) {
    for (uint32_t i = 0; i < 8; i++)
        if (!sem_idle(VFS + 40 * i))
            return 0;
    return 1;
}
static int ordinary_task(uint32_t task) {
    return ram(task, 0x60) && word(CURRENT) == task && word(EXECUTE) == task &&
           word(task + 12) == 0x5441534bu && !byte(task + 0x5a) && !word(task + 0x38);
}
static int32_t native(struct PNNS(lease) * l, int32_t rc, int32_t expected) {
    l->native_status = rc;
    return rc == expected ? PNNS_OK : PNNS_NATIVE;
}
static int identity(struct PNNS(lease) * l) {
    uint32_t m = l->mount, d = l->drive;
    return m == MOUNT && word(m) == PNGL_A_OPS && word(m + 12) == 1u && word(m + 16) == 1u &&
           half(m + 20) == 0u && half(m + 22) == l->handle && word(PNGL_DRIVE) == d &&
           !word(PNGL_NEXT_DRIVE) && ram(d, 0x224) && word(d + 8) == l->volume &&
           word(d + 0x10) == 0x55aaaa55u && half(d + 0x21c) == l->handle && word(d + 0x220) == 1u &&
           word(d) == l->drive_mutex && word(PNGL_LIST_MUTEX) == l->list_mutex &&
           word(PNGL_SERIAL_MUTEX) == l->serial_mutex && word(PNGL_FILE_TABLE) == l->table &&
           ram(l->table, 12) && word(l->table) == l->table_mutex;
}
static int readonly_source(struct PNNS(lease) * l, uint32_t entry, uint32_t slot) {
    static const char name[] = PNG_RESOURCE;
    if (half(entry + 0x244) || half(entry + 0x360) != slot || word(entry + 0x364) != l->task ||
        word(entry + 0x354) != l->table || word(entry + 0x35c) != 1u)
        return 0;
    for (uint32_t i = 0; i < sizeof(name); i++)
        if (byte(entry + 0x254 + i) != (uint8_t)name[i])
            return 0;
    return 1;
}
static int paused_logger(void) {
    return word(LOGGER + 12) == 0x5441534bu && word(LOGGER + 0x5c) == PNGL_LOG_ENTRY &&
           byte(LOGGER + 0x18) == 7u && word(PNGL_LOG_CLOSED) == 1u &&
           !(word(PNGL_LOG_EVENTS) & 1u) && word(PNGL_LOG_PREPARED) == 1u &&
           ram(word(PNGL_LOG_BACKING), 4);
}
static int log_backend(struct PNNS(lease) * l, uint32_t entry, uint32_t slot) {
    static const char name[] = "\\phoe-log.bin";
    if (half(entry + 0x244) != 2u || half(entry + 0x360) != slot || word(entry + 0x364) != LOGGER ||
        word(entry + 0x354) != l->table || word(entry + 0x35c) != 1u || !paused_logger())
        return 0;
    for (uint32_t i = 0; i < sizeof(name); i++)
        if (byte(entry + 0x254 + i) != (uint8_t)name[i])
            return 0;
    return 1;
}
static int count_files(struct PNNS(lease) * l, uint32_t ending) {
    /* The native count returns zero on lock failure too. Check real mutex
     * state before AND after; IRQ/FIQ are masked throughout this admission. */
    if (!mutex_idle(l->table_mutex))
        return PNNS_BUSY;
    l->open_files = FN(uint32_t (*)(uint32_t, uint32_t), PNGL_FILE_COUNT)(l->table, l->handle);
    if (!mutex_idle(l->table_mutex))
        return PNNS_NATIVE;
    uint32_t entries = word(l->table + 4), capacity = half(l->table + 8), found = 0, kept = 0,
             log = 0;
#ifdef PNFT_TEMP_OWNER
    uint32_t temporary = 0;
#endif
    if (!capacity || capacity > 128u || !ram(entries, capacity * 0x368u))
        return PNNS_IDENTITY;
    int result = native(l, FN(int32_t (*)(uint32_t), PNGL_TABLE_TAKE)(l->table), 1);
    if (result)
        return result;
    for (uint32_t i = 0; i < capacity; i++) {
        uint32_t e = entries + i * 0x368u;
        if (!word(e + 0x35c) || half(e + 0x358) != l->handle)
            continue;
        found++;
        if (!kept && readonly_source(l, e, i))
            kept = e;
        else if (!log && log_backend(l, e, i))
            log = e;
#ifdef PNFT_TEMP_OWNER
        else if (!temporary && pnft_cm24_entry(l, e, i))
            temporary = e;
#endif
        else {
            result = PNNS_ACTIVE_FILES;
            break;
        }
    }
    if (native(l, FN(int32_t (*)(uint32_t), PNGL_TABLE_RELEASE)(l->table), 1) ||
        !mutex_idle(l->table_mutex))
        return PNNS_RELEASE;
    if (result)
        return result;
#ifdef PNFT_TEMP_OWNER
    if (pnft_cm24.active && pnft_cm24.phase == PNFT_HELD && pnft_cm24.owner == l->task &&
        !temporary)
        return PNNS_ACTIVE_FILES;
#endif
    if (found != l->open_files)
        return PNNS_IDENTITY;
    if (ending && (kept != l->readonly_entry || log != l->log_entry ||
                   (log && word(PNGL_LOG_BACKING) != l->log_backing_file)))
        return PNNS_ACTIVE_FILES;
    l->observed_readonly_entries = kept ? 1u : 0u;
    if (!ending) {
        l->readonly_entry = kept;
        l->readonly_owner = kept ? word(kept + 0x364) : 0;
        l->log_entry = log;
        l->log_owner = log ? word(log + 0x364) : 0;
        l->log_backing_file = log ? word(PNGL_LOG_BACKING) : 0;
        l->paused_events = log ? word(PNGL_LOG_EVENTS) : 0;
        l->paused_task_state = log ? byte(LOGGER + 0x18) : 0;
    }
    return PNNS_OK;
}

static int unlock(struct PNNS(lease) * l) {
#ifdef PNNS_RECURSIVE_QUEUE
    if (pnq_cm24.active && pnq_cm24_deactivate(l))
        goto uncertain;
#endif
    if (l->owner_entered) {
        if (word(l->drive + 0x14) != l->task || word(l->drive + 0x18) != 1u ||
            native(l, FN(int32_t (*)(uint32_t), PNGL_OWNER_EXIT)(l->drive), 1))
            goto uncertain;
        l->owner_entered = 0;
        if (word(l->drive + 0x14) || word(l->drive + 0x18))
            goto uncertain;
    }
    if (l->drive_acquired) {
        if (native(l, FN(int32_t (*)(uint32_t), PNGL_DRIVE_RELEASE)(l->drive), 1))
            goto uncertain;
        l->drive_acquired = 0;
        if (!mutex_released(l->drive_mutex) || !mutex_released(l->serial_mutex))
            goto uncertain;
    }
    if (l->list_acquired) {
        if (native(l, FN(int32_t (*)(void), PNGL_LIST_RELEASE)(), 1))
            goto uncertain;
        l->list_acquired = 0;
        if (!mutex_released(l->list_mutex))
            goto uncertain;
    }
#ifdef PNNS_RECURSIVE_QUEUE
    if (pnq_cm24_drop_vfs(l))
        goto uncertain;
#endif
    return PNNS_OK;
uncertain:
    l->release_fault = 1;
    return PNNS_RELEASE;
}
static int restore(struct PNNS(lease) * l) {
    masks(l->old_if);
    if (l->preemption_changed) {
        if ((PNNS_FORCE_PREEMPT || l->old_preemption == 10u) &&
            native(l, PREEMPT(l->old_preemption), 8)) {
            l->release_fault = 1;
            return PNNS_RELEASE;
        }
        l->preemption_changed = 0;
    }
    return PNNS_OK;
}

int32_t PNNS(acquire)(struct PNNS(lease) * l) {
    if (!l || l->active || l->drive_acquired || l->owner_entered || l->list_acquired ||
        l->preemption_changed)
        return PNNS_CONTEXT;
    for (uint32_t i = 0; i < sizeof(*l) / 4; i++)
        ((uint32_t*)l)[i] = 0;
    uint32_t status = cpsr();
    l->old_if = status & 0xc0u;
    if (((status & 31u) != 0x13u && (status & 31u) != 0x1fu) || l->old_if)
        return l->result = PNNS_CONTEXT;
    l->task = FN(uint32_t (*)(void), PNG_CURRENT_TASK)();
    /* The standalone close module always calls the native preemption pair.
     * For a nested transaction mask interrupts before inspecting the task and
     * avoid invoking the scheduler twice if already in the desired state. */
    if (!PNNS_FORCE_PREEMPT)
        masks(0xc0u);
    if (!ordinary_task(l->task) || word(PROTECT) || word(PROTECT + 4)) {
        if (!PNNS_FORCE_PREEMPT)
            masks(l->old_if);
        return l->result = PNNS_CONTEXT;
    }
    l->old_preemption = byte(l->task + 0x1b) ? 10u : 8u;
    int32_t old = (PNNS_FORCE_PREEMPT || l->old_preemption == 10u) ? PREEMPT(8u) : 8;
    l->preemption_changed = 1;
    l->stage = 1;
    if (native(l, old, l->old_preemption)) {
        l->release_fault = 1;
        if (!PNNS_FORCE_PREEMPT)
            masks(l->old_if);
        return l->result = PNNS_RELEASE;
    }
    masks(0xc0u);
    int result = PNNS_CONTEXT;
    if (!ordinary_task(l->task) || byte(l->task + 0x1b) || word(PROTECT) || word(PROTECT + 4))
        goto refused;
    result = PNNS_BUSY;
    if (!vfs_idle())
        goto refused;
    result = native(l, FN(int32_t (*)(void), PNGL_FS_READY)(), 0);
    if (result)
        goto refused;
    if (!vfs_idle()) {
        result = PNNS_NATIVE;
        goto refused;
    }
    l->mount = MOUNT;
    l->handle = half(MOUNT + 22);
    l->drive = word(PNGL_DRIVE);
    l->list_mutex = word(PNGL_LIST_MUTEX);
    l->serial_mutex = word(PNGL_SERIAL_MUTEX);
    l->table = word(PNGL_FILE_TABLE);
    result = PNNS_IDENTITY;
    if (!ram(l->drive, 0x224) || !ram(l->table, 12))
        goto refused;
    l->drive_mutex = word(l->drive);
    l->volume = word(l->drive + 8);
    l->table_mutex = word(l->table);
    if (!identity(l) || !ram(l->volume, 0x70) || word(l->drive + 0x14) || word(l->drive + 0x18))
        goto refused;
    result = PNNS_BUSY;
    if (!mutex_idle(l->list_mutex) || !mutex_idle(l->drive_mutex) || !mutex_idle(l->serial_mutex) ||
        !mutex_idle(l->table_mutex))
        goto refused;
#ifdef PNNS_RECURSIVE_QUEUE
    result = pnq_cm24_take_vfs(l);
    if (result)
        goto refused;
#endif
    result = native(l, FN(int32_t (*)(void), PNGL_LIST_TAKE)(), 1);
    if (result)
        goto refused;
    l->list_acquired = 1;
    l->stage = 2;
    result = PNNS_IDENTITY;
    if (FN(uint32_t (*)(uint16_t), PNGL_DRIVE_FIND)((uint16_t)l->handle) != l->drive)
        goto refused;
    result = native(l, FN(int32_t (*)(uint32_t), PNGL_DRIVE_TAKE)(l->drive), 1);
    if (result)
        goto refused;
    l->drive_acquired = 1;
    l->stage = 3;
    if (!mutex_owned(l->drive_mutex) || !mutex_owned(l->serial_mutex)) {
        result = PNNS_NATIVE;
        goto refused;
    }
#ifndef PNNS_RECURSIVE_QUEUE
    result = native(l, FN(int32_t (*)(void), PNGL_LIST_RELEASE)(), 1);
    if (result)
        goto uncertain;
    l->list_acquired = 0;
    if (!mutex_idle(l->list_mutex)) {
        result = PNNS_RELEASE;
        goto uncertain;
    }
#endif
    result = count_files(l, 0);
    if (result == PNNS_RELEASE)
        goto uncertain;
    if (result)
        goto refused;
    result = native(l, FN(int32_t (*)(uint32_t), PNGL_OWNER_ENTER)(l->drive), 1);
    if (result)
        goto refused;
    l->owner_entered = 1;
    l->stage = 4;
    if (word(l->drive + 0x14) != l->task || word(l->drive + 0x18) != 1u) {
        result = PNNS_NATIVE;
        goto refused;
    }
#ifdef PNNS_RECURSIVE_QUEUE
    result = pnq_cm24_activate(l);
    if (result)
        goto refused;
#endif
    l->active = 1;
    masks(l->old_if);
    return l->result = PNNS_OK;
refused:
    if (unlock(l))
        goto uncertain;
    if (restore(l))
        goto uncertain;
    return l->result = result;
uncertain:
    l->release_fault = 1;
    masks(l->old_if);
    return l->result = PNNS_RELEASE;
}

static int32_t finish(struct PNNS(lease) * l, uint32_t teardown) {
    if (!l || !l->active)
        return PNNS_CONTEXT;
    uint32_t status = cpsr();
    if (l->release_fault || !ordinary_task(l->task) || byte(l->task + 0x1b) ||
        ((status & 31u) != 0x13u && (status & 31u) != 0x1fu) || (status & 0xc0u)) {
        l->release_fault = 1;
        return l->result = PNNS_CONTEXT;
    }
    masks(0xc0u);
    int result = PNNS_OK;
    if (!identity(l) ||
#ifdef PNNS_RECURSIVE_QUEUE
        pnq_cm24_validate(l) ||
#else
        !vfs_idle() || !mutex_idle(l->list_mutex) ||
#endif
        !mutex_owned(l->drive_mutex) || !mutex_owned(l->serial_mutex))
        result = PNNS_IDENTITY;
    else
        result = count_files(l, 1);
    if (result) {
        l->release_fault = 1;
        masks(l->old_if);
        return l->result = result;
    }
    if (unlock(l)) {
        masks(l->old_if);
        return l->result = PNNS_RELEASE;
    }
    l->active = 0;
    if (teardown) {
        l->teardown_transferred = 1;
        l->stage = 6;
        masks(l->old_if);
        return l->result = PNNS_OK;
    }
    if (restore(l))
        return l->result = PNNS_RELEASE;
    l->stage = 5;
    return l->result = PNNS_OK;
}
int32_t PNNS(release)(struct PNNS(lease) * l) {
    return finish(l, 0);
}
int32_t PNNS(drop_for_teardown)(struct PNNS(lease) * l) {
    return finish(l, 1);
}
