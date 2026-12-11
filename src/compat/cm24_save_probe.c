/* Offline model-only qualification of the original native rename operation.
 * This intercepts one save, creates only the two named probe files on a clone,
 * and always returns failure to the original save caller. It never calls the
 * document serializer or unlinks an existing target. Not a production fix.
 */
#include <stdint.h>

#define NATIVE(address, type) ((type)(uintptr_t)(address))
typedef void *(*open_fn)(const char *, const char *);
typedef unsigned (*io_fn)(void *, unsigned, unsigned, void *);
typedef int (*file_fn)(void *);
typedef int (*rename_fn)(const char *, const char *);

#define nopen NATIVE(0x10020f50, open_fn)
#define nwrite NATIVE(0x10424bf4, io_fn)
#define nread NATIVE(0x10424760, io_fn)
#define nflush NATIVE(0x10424170, file_fn)
#define nerror NATIVE(0x104240d8, file_fn)
#define nclose NATIVE(0x1042403c, file_fn)
#define nrename NATIVE(0x1049420c, rename_fn)

struct probe_result {
    uint32_t magic, version, calls, stage, complete;
    int32_t rename_return;
    uint32_t a_read, b_read, a_word, b_word;
    uint32_t a_exists_after, replacement_observed, failed;
};

volatile struct probe_result pn34_save_probe_result;
const uint32_t pn34_save_probe_mode = 1;
static const char path_a[] = "/__pn34_rename_a.tmp";
static const char path_b[] = "/__pn34_rename_b.tmp";
static uint32_t word_a = 0x41414141, word_b = 0x42424242;

static int close_checked(void *file)
{
    int failed = nerror(file) != 0;
    if (nflush(file) != 0) failed = 1;
    if (nerror(file) != 0) failed = 1;
    if (nclose(file) != 0) failed = 1;
    return !failed;
}

static int close_reader(void *file)
{
    int failed = nerror(file) != 0;
    if (nclose(file) != 0) failed = 1;
    return !failed;
}

static int absent(const char *path)
{
    void *file = nopen(path, "rb");
    if (!file) return 1;
    nclose(file);
    return 0;
}

static int create_probe(const char *path, uint32_t *word)
{
    void *file = nopen(path, "wb");
    if (!file) return 0;
    unsigned count = nwrite(word, 1, 4, file);
    return close_checked(file) && count == 4;
}

__attribute__((used)) int pn34_save_probe(void *document, const char *filename)
{
    (void)document; (void)filename;
    volatile struct probe_result *r = &pn34_save_probe_result;
    r->calls++;
    if (r->calls != 1) return 0;
    r->magic = 0x3452504e; /* NPR4, checked as a numeric word by the observer. */
    r->version = 1;
    r->stage = 1;
    /* The execution harness additionally proves these names absent in the
     * starting clone. If either can be opened, do not touch either name. */
    if (!absent(path_a) || !absent(path_b)) goto failed;
    r->stage = 2;
    if (!create_probe(path_a, &word_a)) goto failed;
    r->stage = 3;
    if (!create_probe(path_b, &word_b)) goto failed;
    r->stage = 4;
    r->rename_return = nrename(path_a, path_b);
    r->stage = 5;
    void *file = nopen(path_b, "rb");
    uint32_t value = 0;
    if (!file) goto failed;
    r->b_read = nread(&value, 1, 4, file);
    r->b_word = value;
    if (!close_reader(file)) goto failed;
    file = nopen(path_a, "rb");
    r->a_exists_after = file != 0;
    if (file) {
        value = 0;
        r->a_read = nread(&value, 1, 4, file);
        r->a_word = value;
        if (!close_reader(file)) goto failed;
    }
    r->replacement_observed = r->rename_return == 0 && r->b_read == 4 &&
        r->b_word == word_a && !r->a_exists_after;
    r->stage = 6;
    r->complete = 1;
    return 0;
failed:
    r->failed = 1;
    r->complete = 1;
    return 0;
}
