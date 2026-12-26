/* Reuse the existing selected-volume binding and the actual ARM service caller.
 * Only this model test driver knows about the transport mailbox. */
#define run_test run_standalone
#include "cx_resident.c"
#undef run_test

#define MAILBOX ((volatile uint32_t*)0x13320000)
#define EXCHANGE ((void (*)(void))0x1330f000)

void run_test(void) {
    uint32_t seq = 0, op = 0, lba = 0, count = 0;
    uint32_t* data = (uint32_t*)pnr_configuration.payload_ptr;
    int32_t status = request(PNR_INIT, 1, 0, 0);
    for (;;) {
        MAILBOX[0] = seq;
        MAILBOX[1] = (uint32_t)status;
        MAILBOX[2] = (!status && op == 1) ? count : 0;
        MAILBOX[3] = pnr_format3.transaction.generation;
        MAILBOX[4] = pnr_stats.fault;
        MAILBOX[5] = op;
        MAILBOX[6] = lba;
        MAILBOX[7] = pnr_configuration.identity.sectors;
        if (!status && op == 1)
            for (unsigned i = 0; i < count * 512; i++)
                MAILBOX[8 + i] = data[i];
        EXCHANGE();
        if (status || op == 5) {
            if (!status)
                RESULT[0] = 100;
            return;
        }
        seq++;
        op = MAILBOX[1];
        lba = MAILBOX[2];
        count = MAILBOX[3];
        if (!seq || MAILBOX[0] != seq || !op || op > 5 ||
            (op <= 2 ? !count || count > 4 : count || lba))
            return;
        if (op == 2)
            for (unsigned i = 0; i < count * 512; i++)
                data[i] = MAILBOX[8 + i];
        unsigned operation = op == 4 ? PNR_STATUS : (op == 5 ? PNR_SHUTDOWN : op);
        status = request(operation, seq + 1, lba, count);
    }
}
