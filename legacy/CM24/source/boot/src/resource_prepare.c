/* SPDX-License-Identifier: MIT
 * Ordinary OS file operations only. PNRS keeps the original TI header outside
 * WebTILP's first-1024-byte OS classifier window. Creation from PNRS retains a
 * complete source preflight before any temporary file. The actual copy stream
 * is hashed and every new output independently read back before final rename.
 */
#include "pn_resource_prepare.h"
#include "vendor/7zip/Sha256.h"

typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *, const char *);
extern uint32_t pn_fread(void *, uint32_t, uint32_t, PN_FILE *);
extern uint32_t pn_fwrite(const void *, uint32_t, uint32_t, PN_FILE *);
extern int pn_fclose(PN_FILE *);
extern int pn_ferror(PN_FILE *);
extern int pn_mkdir(const char *, int);
extern int pn_rmdir(const char *);
extern int pn_unlink(const char *);
extern int pn_rename(const char *, const char *);
extern volatile int *pn_errno_addr(void);

/* The upstream Ndless/newlib bridge reads OS errno through e_errno_addr.
 * These are the ordinary POSIX errno values used by that public ABI. */
#define PN_ENOENT 2
#define PN_EEXIST 17
static const char root_resource[] = "/phoe-os.tcc2";
static const uint8_t magic[8] = {'P','N','R','S','\r','\n',0x1a,'\n'};

static uint32_t rd32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static int same(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t diff = 0;
    while (n--) diff |= *a++ ^ *b++;
    return diff == 0;
}
static int sibling(char *out, const char *program, const char *name) {
    uint32_t n = 0, slash = 0;
    while (program[n]) {
        if (n >= 220) return 0;
        out[n] = program[n];
        if (program[n] == '/') slash = n + 1;
        ++n;
    }
    if (!slash) return 0;
    for (n = 0;; ++n) {
        if (slash + n >= 255) return 0;
        out[slash + n] = name[n];
        if (!name[n]) return 1;
    }
}
/* A failed open is absent only for ENOENT. An unreadable existing file must not
 * be mistaken for a free destination or for permission to try a fallback. */
static PN_FILE *open_read(const char *path, int *absent) {
    volatile int *error = pn_errno_addr();
    *error = 0;
    PN_FILE *f = pn_fopen(path, "rb");
    *absent = !f && *error == PN_ENOENT;
    return f;
}
static int check_header(PN_FILE *f, uint8_t *scratch, uint32_t bytes,
                        const uint8_t expected[32]) {
    if (pn_fread(scratch, 1, PNRS_HEADER_BYTES, f) != PNRS_HEADER_BYTES ||
        !same(scratch, magic, 8) || rd32(scratch + 8) != 1 ||
        rd32(scratch + 12) != PNRS_HEADER_BYTES ||
        rd32(scratch + 16) != bytes || rd32(scratch + 20) != 0 ||
        !same(scratch + 24, expected, 32)) return 0;
    for (uint32_t n = 56; n < PNRS_HEADER_BYTES; ++n)
        if (scratch[n]) return 0;
    return 1;
}
/* Consume the exact payload through EOF, hashing actual bytes. Optional output
 * uses the same stream and is never an existing user path. The caller closes
 * both files and checks every close result before accepting this operation. */
static int consume(PN_FILE *input, PN_FILE *output, uint8_t *scratch,
                   uint32_t bytes, const uint8_t expected[32]) {
    CSha256 state;
    uint8_t hash[32], extra;
    Sha256_Init(&state);
    for (uint32_t done = 0; done < bytes;) {
        uint32_t n = bytes - done;
        if (n > PNRS_SCRATCH_BYTES) n = PNRS_SCRATCH_BYTES;
        if (pn_fread(scratch, 1, n, input) != n) return 0;
        Sha256_Update(&state, scratch, n);
        if (output && pn_fwrite(scratch, 1, n, output) != n) return 0;
        done += n;
    }
    if (pn_fread(&extra, 1, 1, input) != 0 || pn_ferror(input)) return 0;
    if (output && pn_ferror(output)) return 0;
    Sha256_Final(&state, hash);
    return same(hash, expected, 32);
}
/* Return 1 for the exact existing resource, 0 for absence, -1 for every other
 * state. This routine does not write, rename or remove anything. */
static int root_state(uint8_t *scratch, uint32_t bytes, const uint8_t expected[32]) {
    int absent;
    PN_FILE *f = open_read(root_resource, &absent);
    if (!f) return absent ? 0 : -1;
    int valid = consume(f, 0, scratch, bytes, expected);
    if (pn_fclose(f)) valid = 0;
    return valid ? 1 : -1;
}
static void temporary_paths(char dir[15], char file[29], uint32_t number) {
    static const char prefix[] = "/phoe-res-";
    static const char suffix[] = "/resource.tmp";
    if (!number) {
        for (uint32_t n = 0; n < 10; ++n) dir[n] = prefix[n];
        for (uint32_t n = 10; n < 14; ++n) dir[n] = '0';
        dir[14] = 0;
    } else {
        /* Called in order 0000..9999. Avoid libgcc division in the PIC PRG. */
        for (uint32_t n = 14; n-- > 10;) {
            if (dir[n] != '9') { ++dir[n]; break; }
            dir[n] = '0';
        }
    }
    for (uint32_t n = 0; n < 14; ++n) file[n] = dir[n];
    for (uint32_t n = 0; n < sizeof(suffix); ++n) file[14 + n] = suffix[n];
}

int pn_prepare_resource(const char *program, uint8_t *scratch,
                        uint32_t expected_bytes, const uint8_t expected_sha[32]) {
    int state = root_state(scratch, expected_bytes, expected_sha);
    if (state) return state == 1 ? PN_RESOURCE_OK : PN_RESOURCE_EXISTING;

    char path[256], dir[15], temp[29];
    int absent, wrapped = 1, owned_dir = 0, owned_file = 0;
    PN_FILE *input = 0, *output = 0;
    int result = PN_RESOURCE_SOURCE;
    if (!sibling(path, program, "resource.pnrs.tns")) return PN_RESOURCE_PATH;
    input = open_read(path, &absent);
    if (!input && absent) {
        /* Compatibility for a legacy plain file already on the device. The
         * transfer package contains only resource.pnrs.tns. */
        wrapped = 0;
        if (!sibling(path, program, "phoe-os.tcc2.tns")) return PN_RESOURCE_PATH;
        input = open_read(path, &absent);
    }
    if (!input) return PN_RESOURCE_SOURCE;
    int valid = (!wrapped || check_header(input, scratch, expected_bytes, expected_sha)) &&
                consume(input, 0, scratch, expected_bytes, expected_sha);
    if (pn_fclose(input)) valid = 0;
    input = 0;
    if (!valid) return PN_RESOURCE_SOURCE;

    for (uint32_t n = 0; n < 10000; ++n) {
        temporary_paths(dir, temp, n);
        *pn_errno_addr() = 0;
        if (pn_mkdir(dir, 0777) == 0) { owned_dir = 1; break; }
        if (*pn_errno_addr() != PN_EEXIST) return PN_RESOURCE_TEMP;
    }
    if (!owned_dir) return PN_RESOURCE_TEMP;
    input = open_read(path, &absent);
    if (!input || (wrapped && !check_header(input, scratch, expected_bytes, expected_sha))) goto cleanup;
    result = PN_RESOURCE_WRITE;
    /* Even a failed fopen may have created the path. Its parent is ours. */
    owned_file = 1;
    output = pn_fopen(temp, "wb");
    if (!output) goto cleanup;
    valid = consume(input, output, scratch, expected_bytes, expected_sha);
    if (pn_fclose(input)) valid = 0;
    input = 0;
    if (pn_fclose(output)) valid = 0;
    output = 0;
    if (!valid) goto cleanup;

    result = PN_RESOURCE_READBACK;
    input = open_read(temp, &absent);
    if (!input) goto cleanup;
    valid = consume(input, 0, scratch, expected_bytes, expected_sha);
    if (pn_fclose(input)) valid = 0;
    input = 0;
    if (!valid) goto cleanup;

    /* Recheck immediately before rename; never replace an observed root file.
     * A correct resource appearing during preparation can simply be reused. */
    state = root_state(scratch, expected_bytes, expected_sha);
    if (state) { result = state == 1 ? PN_RESOURCE_OK : PN_RESOURCE_EXISTING; goto cleanup; }
    result = PN_RESOURCE_RENAME;
    if (pn_rename(temp, root_resource)) goto cleanup;
    owned_file = 0;
    result = PN_RESOURCE_OK;
cleanup:
    if (input && pn_fclose(input)) result = PN_RESOURCE_SOURCE;
    if (output && pn_fclose(output)) result = PN_RESOURCE_WRITE;
    if (owned_file) {
        *pn_errno_addr() = 0;
        if (pn_unlink(temp) && *pn_errno_addr() != PN_ENOENT) result = PN_RESOURCE_CLEANUP;
    }
    if (owned_dir && pn_rmdir(dir)) result = PN_RESOURCE_CLEANUP;
    return result;
}


/* Direct I contains the exact STORED member from the pinned outer container.
 * A new parent and member are copied from the same second, fully hashed source
 * stream. An existing parent is verified while extracting into an exclusively
 * owned temporary member file; an invalid parent cannot publish that member.
 * Every new file receives its own complete independent readback before rename.
 * No allocation, seek, ZIP decoder, raw NAND access or new OS API is needed. */
#define PN_EMBED_OFFSET 11123593u
#define PN_EMBED_BYTES 1728059u
#define PN_EMBED_TCC2_BYTES 14544630u
static const char root_embedded[] = "/phoe-embed.zip";
static const uint8_t embedded_sha[32] = {
    0x1a,0x27,0x49,0xd4,0xe6,0xfa,0x94,0x67,
    0xea,0x5f,0x5e,0xe6,0x92,0x7a,0x8d,0xc3,
    0x15,0x75,0xbe,0xa7,0x66,0xe2,0xe7,0xdd,
    0xd9,0x55,0xa3,0x1b,0x6b,0x04,0xc0,0x0f
};
static int embedded_state(uint8_t *scratch) {
    int absent;
    PN_FILE *f = open_read(root_embedded, &absent);
    if (!f) return absent ? 0 : -1;
    int valid = consume(f, 0, scratch, PN_EMBED_BYTES, embedded_sha);
    if (pn_fclose(f)) valid = 0;
    return valid ? 1 : -1;
}
static int consume_embedded(PN_FILE *input, PN_FILE *parent_output, PN_FILE *output,
                            uint8_t *scratch, const uint8_t parent_sha[32]) {
    CSha256 parent_state, member_state;
    uint8_t parent_hash[32], member_hash[32], extra;
    uint32_t member_done = 0;
    Sha256_Init(&parent_state);
    Sha256_Init(&member_state);
    for (uint32_t done = 0; done < PN_EMBED_TCC2_BYTES;) {
        uint32_t n = PN_EMBED_TCC2_BYTES - done;
        if (n > PNRS_SCRATCH_BYTES) n = PNRS_SCRATCH_BYTES;
        if (pn_fread(scratch, 1, n, input) != n) return 0;
        Sha256_Update(&parent_state, scratch, n);
        if (parent_output && pn_fwrite(scratch, 1, n, parent_output) != n) return 0;
        /* All operands are bounded by this exact 14,544,630-byte container. */
        uint32_t begin = done > PN_EMBED_OFFSET ? done : PN_EMBED_OFFSET;
        uint32_t end = done + n;
        if (end > PN_EMBED_OFFSET + PN_EMBED_BYTES)
            end = PN_EMBED_OFFSET + PN_EMBED_BYTES;
        if (begin < end) {
            uint32_t count = end - begin;
            const uint8_t *part = scratch + (begin - done);
            Sha256_Update(&member_state, part, count);
            if (pn_fwrite(part, 1, count, output) != count) return 0;
            member_done += count;
        }
        done += n;
    }
    if (member_done != PN_EMBED_BYTES ||
        pn_fread(&extra, 1, 1, input) != 0 ||
        pn_ferror(input) || pn_ferror(output) ||
        (parent_output && pn_ferror(parent_output))) return 0;
    Sha256_Final(&parent_state, parent_hash);
    Sha256_Final(&member_state, member_hash);
    return same(parent_hash, parent_sha, 32) &&
           same(member_hash, embedded_sha, 32);
}
struct resource_temp {
    char dir[15], path[29];
    int owned_dir, owned_file;
};
static int create_temp(struct resource_temp *temp, PN_FILE **output,
                       int temp_error, int write_error) {
    for (uint32_t n = 0; n < 10000; ++n) {
        temporary_paths(temp->dir, temp->path, n);
        *pn_errno_addr() = 0;
        if (pn_mkdir(temp->dir, 0777) == 0) { temp->owned_dir = 1; break; }
        if (*pn_errno_addr() != PN_EEXIST) return temp_error;
    }
    if (!temp->owned_dir) return temp_error;
    /* A failed fopen may have created a file inside our exclusive directory. */
    temp->owned_file = 1;
    *output = pn_fopen(temp->path, "wb");
    return *output ? PN_RESOURCE_OK : write_error;
}
static void close_checked(PN_FILE **file, int *valid) {
    if (*file) {
        if (pn_fclose(*file)) *valid = 0;
        *file = 0;
    }
}
static int readback_temp(const struct resource_temp *temp, uint8_t *scratch,
                         uint32_t bytes, const uint8_t expected[32]) {
    int absent;
    PN_FILE *file = open_read(temp->path, &absent);
    if (!file) return 0;
    int valid = consume(file, 0, scratch, bytes, expected);
    close_checked(&file, &valid);
    return valid;
}
static int cleanup_temp(struct resource_temp *temp, int result, int error) {
    if (temp->owned_file) {
        *pn_errno_addr() = 0;
        if (pn_unlink(temp->path) && *pn_errno_addr() != PN_ENOENT) result = error;
    }
    if (temp->owned_dir && pn_rmdir(temp->dir)) result = error;
    return result;
}
/* Reuse a fully verified file that appeared in the meantime; never replace an
 * observed existing file. As in the original API, absence-check + rename is
 * not an atomic no-replace operation against arbitrary concurrent writers. */
static int publish_temp(struct resource_temp *temp, uint8_t *scratch,
                        uint32_t bytes, const uint8_t expected[32], int embedded) {
    int state = embedded ? embedded_state(scratch) : root_state(scratch, bytes, expected);
    if (state) return state == 1 ? PN_RESOURCE_OK :
        (embedded ? PN_RESOURCE_EMBED_EXISTING : PN_RESOURCE_EXISTING);
    if (pn_rename(temp->path, embedded ? root_embedded : root_resource))
        return embedded ? PN_RESOURCE_EMBED_RENAME : PN_RESOURCE_RENAME;
    temp->owned_file = 0;
    return PN_RESOURCE_OK;
}

int pn_prepare_direct_i_resources(const char *program, uint8_t *scratch,
                                  uint32_t expected_bytes,
                                  const uint8_t expected_sha[32]) {
    if (expected_bytes != PN_EMBED_TCC2_BYTES) return PN_RESOURCE_EMBED_SOURCE;
    int absent, valid, wrapped = 1, result = PN_RESOURCE_OK;
    PN_FILE *input = open_read(root_resource, &absent);
    PN_FILE *parent_output = 0, *member_output = 0;
    struct resource_temp parent_temp, member_temp;
    parent_temp.owned_dir = parent_temp.owned_file = 0;
    member_temp.owned_dir = member_temp.owned_file = 0;
    if (!input && !absent) return PN_RESOURCE_EXISTING;

    /* The existing member always receives its complete hash/EOF/close check.
     * Never infer validity from presence, size, timestamp or a prior boot. */
    int state = embedded_state(scratch);
    if (state < 0) {
        result = PN_RESOURCE_EMBED_EXISTING;
        goto cleanup;
    }
    if (state == 1) {
        if (!input) return pn_prepare_resource(program, scratch, expected_bytes, expected_sha);
        valid = consume(input, 0, scratch, expected_bytes, expected_sha);
        close_checked(&input, &valid);
        return valid ? PN_RESOURCE_OK : PN_RESOURCE_EXISTING;
    }

    if (input) {
        /* One read of the existing parent both verifies all bytes and extracts
         * the exact member. Only a private temporary path is written before
         * the final parent/member digests, EOF, and every close have passed. */
        result = create_temp(&member_temp, &member_output,
                             PN_RESOURCE_EMBED_TEMP, PN_RESOURCE_EMBED_WRITE);
        if (result) goto cleanup;
        valid = consume_embedded(input, 0, member_output, scratch, expected_sha);
        close_checked(&input, &valid);
        close_checked(&member_output, &valid);
        result = PN_RESOURCE_EMBED_WRITE;
        if (!valid) goto cleanup;
    } else {
        /* Preserve the PNRS source preflight before any new write. Reopen and
         * recheck its entire header for the copy, hash that actual second
         * stream, and derive both outputs from the same verified bytes. */
        char path[256];
        result = PN_RESOURCE_PATH;
        if (!sibling(path, program, "resource.pnrs.tns")) goto cleanup;
        input = open_read(path, &absent);
        if (!input && absent) {
            wrapped = 0;
            if (!sibling(path, program, "phoe-os.tcc2.tns")) goto cleanup;
            input = open_read(path, &absent);
        }
        result = PN_RESOURCE_SOURCE;
        if (!input) goto cleanup;
        valid = (!wrapped || check_header(input, scratch, expected_bytes, expected_sha)) &&
                consume(input, 0, scratch, expected_bytes, expected_sha);
        close_checked(&input, &valid);
        if (!valid) goto cleanup;

        input = open_read(path, &absent);
        if (!input || (wrapped && !check_header(input, scratch, expected_bytes, expected_sha))) goto cleanup;
        result = create_temp(&parent_temp, &parent_output, PN_RESOURCE_TEMP, PN_RESOURCE_WRITE);
        if (result) goto cleanup;
        result = create_temp(&member_temp, &member_output,
                             PN_RESOURCE_EMBED_TEMP, PN_RESOURCE_EMBED_WRITE);
        if (result) goto cleanup;
        valid = consume_embedded(input, parent_output, member_output, scratch, expected_sha);
        close_checked(&input, &valid);
        close_checked(&parent_output, &valid);
        close_checked(&member_output, &valid);
        result = PN_RESOURCE_EMBED_WRITE;
        if (!valid) goto cleanup;
        result = PN_RESOURCE_READBACK;
        if (!readback_temp(&parent_temp, scratch, expected_bytes, expected_sha)) goto cleanup;
    }

    result = PN_RESOURCE_EMBED_READBACK;
    if (!readback_temp(&member_temp, scratch, PN_EMBED_BYTES, embedded_sha)) goto cleanup;
    if (parent_temp.owned_file) {
        result = publish_temp(&parent_temp, scratch, expected_bytes, expected_sha, 0);
        if (result) goto cleanup;
    }
    /* Publishing the parent succeeded, or an exact existing parent was used.
     * A later member rename failure leaves that correct parent in place. The
     * next launch safely retries only the missing member; no rollback deletes
     * a published file that an ordinary OS user could already have opened. */
    result = publish_temp(&member_temp, scratch, PN_EMBED_BYTES, embedded_sha, 1);
cleanup:
    if (input && pn_fclose(input)) result = PN_RESOURCE_EMBED_SOURCE;
    if (parent_output && pn_fclose(parent_output)) result = PN_RESOURCE_WRITE;
    if (member_output && pn_fclose(member_output)) result = PN_RESOURCE_EMBED_WRITE;
    result = cleanup_temp(&member_temp, result, PN_RESOURCE_EMBED_CLEANUP);
    result = cleanup_temp(&parent_temp, result, PN_RESOURCE_CLEANUP);
    return result;
}

const char *pn_resource_error(int result) {
    switch (result) {
    case PN_RESOURCE_PATH: return "Launcher path is invalid.";
    case PN_RESOURCE_EXISTING: return "The existing resource container is different or unreadable. No file was replaced.";
    case PN_RESOURCE_SOURCE: return "Place the matching, complete resource.pnrs.tns beside this launcher.";
    case PN_RESOURCE_TEMP: return "Cannot create a temporary resource directory. The original OS remains active.";
    case PN_RESOURCE_WRITE: return "Resource copy failed. The original OS remains active.";
    case PN_RESOURCE_READBACK: return "Resource readback verification failed. The original OS remains active.";
    case PN_RESOURCE_RENAME: return "Resource rename failed. The original OS remains active.";
    case PN_RESOURCE_CLEANUP: return "Temporary resource cleanup failed. Preserve the files and report this error.";
    case PN_RESOURCE_EMBED_EXISTING: return "The existing /phoe-embed.zip is different or unreadable. No file was replaced.";
    case PN_RESOURCE_EMBED_SOURCE: return "The verified resource container is unavailable for direct I preparation.";
    case PN_RESOURCE_EMBED_TEMP: return "Cannot create a temporary embedded-resource directory.";
    case PN_RESOURCE_EMBED_WRITE: return "Embedded-resource copy or source verification failed. The original OS remains active.";
    case PN_RESOURCE_EMBED_READBACK: return "Embedded-resource readback verification failed. The original OS remains active.";
    case PN_RESOURCE_EMBED_RENAME: return "Embedded-resource rename failed. The original OS remains active.";
    case PN_RESOURCE_EMBED_CLEANUP: return "Embedded-resource cleanup failed. Preserve the files and report this error.";
    default: return "Resource preparation failed. The original OS remains active.";
    }
}
