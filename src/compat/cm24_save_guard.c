/* Exact-CM24 offline candidate: stage a document, propagate native errors,
 * and publish only through the observed no-replace native rename operation.
 * Existing-target overwrite is deliberately unsupported. No target unlink.
 */
#include "../save_service/pn_guest_64.h"
#include <stdint.h>
#include <stddef.h>
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
#include "cm24_save_publish.h"
#ifdef PNFT_TEMP_OWNER
#include "cm24_temp_owner.h"
#endif
#ifdef PNMP_OOM_DIAGNOSTIC
#include "cm24_oom_probe.h"
#endif
#endif

#define FN(address, type) ((type)(uintptr_t)(address))
typedef int (*open_fd_fn)(const char *, int, unsigned);
typedef int (*close_fd_fn)(int);
typedef int (*path_fn)(const char *);
typedef int (*rename_fn)(const char *, const char *);
typedef int (*one_fn)(void *);
typedef unsigned (*write_fn)(const void *, unsigned, unsigned, void *);
typedef int (*content_fn)(void *, const void *, int, int);

#define open_exclusive FN(PNG_OPEN, open_fd_fn)
#define close_fd FN(PNG_CLOSE, close_fd_fn)
#define remove_owned_temp FN(PNG_UNLINK, path_fn)
#define rename_no_replace FN(PNG_RENAME, rename_fn)
#define path_bookkeeping FN(0x1005b668, path_fn)
#define native_ferror FN(PNG_FERROR, one_fn)
#define native_fflush FN(PNG_FFLUSH, one_fn)
#define native_fclose FN(PNG_FCLOSE, one_fn)
#define native_archive_finish FN(0x10366efc, one_fn)
#define native_archive_free FN(0x10361940, one_fn)

extern int pn34_original_save(void *, const char *);
#ifndef PN34_SAVE_WRAPPER_EXTERNAL
const uint32_t pn34_save_guard_mode = 2;
#define NOTE_ERROR(reason,status) ((void)0)
#else
extern void pn34_save_note_error(uint32_t,int32_t);
#define NOTE_ERROR(reason,status) pn34_save_note_error(reason,status)
#endif

#ifdef PN34_SAVE_WRAPPER_EXTERNAL
void *pn34_checked_archive_open(const char *path,const char *mode)
{
    struct pnsp_serializer_receipt *t=&pnsp_serializer;
    t->archive_open_calls++;
    t->path_matches_reserved=path==pnsp_cm24.paths.temporary&&pnsp_cm24.temp_reserved&&
        mode&&mode[0]=='w'&&mode[1]=='b'&&!mode[2];
    if(!t->path_matches_reserved){pn34_save_note_source(PNSP_ARCHIVE_OWNERSHIP);return 0;}
#ifdef PNFT_TEMP_OWNER
    if(!pnft_cm24_archive_ready(path)){pn34_save_note_source(PNSP_ARCHIVE_OWNERSHIP);return 0;}
#endif
    /* Original 10361c74 unconditionally memset(malloc(0x34),0,0x34).
     * Preserve its object layout and native file call, but check allocation. */
    uint8_t *archive=
#ifdef PNMP_OOM_DIAGNOSTIC
        pnmp_archive_allocate(0x34);
#else
        FN(0x103292e0,void *(*)(uint32_t))(0x34);
#endif
    if(!archive){pn34_save_note_source(PNSP_ARCHIVE_OOM);return 0;}
    t->archive=(uint32_t)(uintptr_t)archive;
    for(uint32_t i=0;i<0x34;i++)archive[i]=0;
    void *file=FN(0x10020f50,void *(*)(const char *,const char *))(path,
#ifdef PNFT_TEMP_OWNER
        "r+b"
#else
        mode
#endif
    );
    if(!file){FN(0x1032905c,void (*)(void *))(archive);t->archive_freed++;pn34_save_note_source(PNSP_ARCHIVE_OPEN);return 0;}
    *(void **)archive=file;
    t->archive=(uint32_t)(uintptr_t)archive;t->file=(uint32_t)(uintptr_t)file;t->archive_opened=1;
    return archive;
}
#endif

/* Called only from the exact document writer and its archive write helpers.
 * The original native fwrite returns an item count. Record a short write in
 * the exact FILE error flag that original ferror reads, without changing the
 * return count. Zero-sized writes retain their original no-op semantics. */
unsigned pn34_checked_fwrite(const void *p, unsigned size, unsigned count, void *file)
{
    unsigned done = FN(PNG_FWRITE, write_fn)(p, size, count, file);
    if (file && size && count && done != count) {
        ((uint32_t *)file)[3] |= 0x200;
        NOTE_ERROR(1u,(int32_t)done);
    }
    return done;
}

/* Only the patched document writer installs this callback. Its context is
 * original sp+0x1c; sp+8 is a verified unused outgoing-argument word in this
 * exact writer frame. The callback is synchronous and the sticky error word
 * therefore belongs to this invocation, with no global/reentrancy state. */
int pn34_checked_content(void *context, const void *data, int count, int final)
{
    int status = FN(0x1005b8a8, content_fn)(context, data, count, final);
    if (status != 0) {
        *(uint32_t *)((unsigned char *)context - 0x14) = 1;
        NOTE_ERROR(2u,status);
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
        pn34_save_note_source(PNSP_CONTENT);
#endif
    }
    return status;
}

/* Original archive close finalizes ZIP records before fclose. Preserve that
 * ordering, inspect the original FILE error flag before it can be cleared by
 * fclose, and explicitly flush pending bytes. Every return is a real native
 * result; this does not emulate storage or acknowledge a failed write. */
int pn34_checked_archive_close(void *archive)
{
    if (!archive) return 0;
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
    struct pnsp_serializer_receipt *t=&pnsp_serializer;
    t->archive_close_calls++;
    if(t->archive_close_calls!=1||!t->archive_opened||t->archive!=(uint32_t)(uintptr_t)archive||
       t->file!=(uint32_t)(uintptr_t)*(void **)archive){
        pn34_save_note_source(PNSP_ARCHIVE_OWNERSHIP);NOTE_ERROR(32u,0);return 0;
    }
#endif
    void *file = *(void **)archive;
    int failed = file == 0, status;
    if(failed)NOTE_ERROR(32u,0);
    if (file) {
        if (((unsigned char *)archive)[0x30] == 0) native_archive_finish(archive);
        status=native_ferror(file);
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
        t->ferror_before=status;
#endif
        if(status){failed=1;NOTE_ERROR(4u,status);}
        status=native_fflush(file);
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
        t->fflush_calls++;t->flush_status=status;
#endif
        if(status){failed=1;NOTE_ERROR(8u,status);}
        status=native_ferror(file);
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
        t->ferror_after=status;
#endif
        if(status){failed=1;NOTE_ERROR(4u,status);}
        status=native_fclose(file);
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
        t->fclose_calls++;t->close_status=status;
#endif
        if(status){failed=1;NOTE_ERROR(16u,status);}
    }
    native_archive_free(archive);
#ifdef PN34_SAVE_WRAPPER_EXTERNAL
    t->archive_freed++;t->close_complete=1;
#endif
    return !failed;
}

#ifndef PN34_SAVE_WRAPPER_EXTERNAL
int pn34_save_guard(void *document, const char *filename)
{
    static const char suffix[] = ".pn34tmp.tns";
    char temporary[257];
    if (!document || !filename) return 0;
    unsigned length = 0;
    while (length < sizeof(temporary)-sizeof(suffix) && filename[length]) {
        temporary[length] = filename[length];
        ++length;
    }
    if (!length || filename[length]) return 0;
    for (unsigned i=0; i<sizeof(suffix); ++i) temporary[length+i] = suffix[i];

    /* 0x32 maps in native 0x10493564 to write|create|exclusive (REL 0x501).
     * The native fopen mode parser has no 'x' mode. Reserve the deterministic
     * same-directory name through its actual exclusive open/close first. */
    int descriptor = open_exclusive(temporary, 0x32, 0x180);
    if (descriptor < 0) return 0;
    if (close_fd(descriptor)) {
        remove_owned_temp(temporary);
        return 0;
    }
    uint32_t previous_modified = ((uint32_t *)document)[4];
    int saved = pn34_original_save(document, temporary);
    if (saved != 1) {
        ((uint32_t *)document)[4] = previous_modified;
        remove_owned_temp(temporary);
        return 0;
    }
    if (rename_no_replace(temporary, filename)) {
        /* The proven native primitive rejects an existing target and leaves
         * both names intact. Retain this one fully serialized recovery copy;
         * exclusive creation bounds future retries to this same one name. */
        ((uint32_t *)document)[4] = previous_modified;
        return 0;
    }
    path_bookkeeping(filename);
    return 1;
}
#endif
