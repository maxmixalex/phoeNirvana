// Equivalent host initialization: the established MAP_SHARED|MAP_ANON flag
// mapping is zeroed by removing its backing pages. No guest memory is involved.
// Original memset remains the fallback when sparse zero is unavailable.
static bool pn_history_zero_flags(void) {
    void *p = mem_and_flags + MEM_MAXSIZE;
    if (getenv("PN_HISTORY_SPARSE_FLAGS")) {
        if (madvise(p, MEM_MAXSIZE, MADV_REMOVE) == 0) {
            fprintf(stderr, "history host flags: sparse zero %u bytes\n", MEM_MAXSIZE);
            return true;
        }
        perror("history sparse flags unavailable; original memset fallback");
    }
    memset(p, 0, MEM_MAXSIZE);
    return true;
}
