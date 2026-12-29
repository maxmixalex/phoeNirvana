/* SPDX-License-Identifier: MIT
 * Both editions use the native message dialog and its localized OK action.
 * Size only this instance before showing it.
 */
#include "guest_identity.h"
#include "pnui_profiles.inc"
#include <stdint.h>

/* USB tasks and menu tasks sometimes have alias stacks at 0x1800xxxx.
 * The original CM provider accepts only direct-map outputs. Keep its scratch
 * words in this module and copy them only after a fresh successful read. */
extern const struct pn_platform_identity pnui_identity;
#if PN_GUEST_CAS
extern int pncm31_service_identity_c(uint32_t* product, uint32_t* revision);
#else
extern const uint32_t pnui_revision;
#endif

static const struct pn_platform_identity* identify(uint32_t* revision) {
    const struct pn_platform_identity* id = &pnui_identity;
    if (!pn_platform_identity_valid(id))
        return NULL;
#if PN_GUEST_CAS
    static uint32_t product, hardware;
    if (pncm31_service_identity_c(&product, &hardware) || product != id->manufacturing_product)
        return NULL;
    if (revision)
        *revision = hardware;
#else
    if (revision) {
        uint32_t word = pnui_revision;
        if ((word >> 16) != (~word & 0xffffu))
            return NULL;
        *revision = word & 0xffffu;
    }
#endif
    return id;
}

const struct pn_platform_identity* pn_guest_identity(void) {
    return identify(NULL);
}

int pn_guest_board(uint32_t* product, uint32_t* revision) {
    if (!product || !revision || product == revision)
        return 0;
    const struct pn_platform_identity* id = identify(revision);
    if (!id)
        return 0;
    *product = id->manufacturing_product;
    return 1;
}

/* The native formatter already supplies the localized brand and CAS suffix.
 * Preserve its original lookup if the boot record is unavailable. */
extern const uint16_t* png_orig_model(void);
const uint16_t* pnui_about_model(void) {
    const struct pn_platform_identity* id = pn_guest_identity();
    if (id)
        return id->model == PN_BOARD_MODEL(PN_BOARD_CM) ? u"CM-C" : u"CX";
    return png_orig_model();
}

/* The guest linker binds the matching UI entry points for the OS edition. */
extern void* png_create_message(void* parent, const uint16_t* title, const uint16_t* body,
                                unsigned icon, unsigned flags, void** ok, uint32_t* config);
extern void* png_dialog_root(void* dialog);
extern void png_minimum_size(void* view, unsigned width, unsigned height);
extern void png_preferred_size(void* view, unsigned width, unsigned height);
extern int png_dialog_focus(void* dialog, void* control);
extern int png_dialog_run(void* dialog, unsigned modal);
extern int png_dialog_close(void* dialog);

/* Guest 6.x UiComponent prefix. The iconless message constructor adds a
 * panel containing a TextPane, then a separate panel for the OK action. */
struct pnui_component {
    uint32_t header[11];
    struct pnui_component* child;
    uint32_t links[4];
    uint32_t kind;
};

void pnui_about_dialog(void* parent, const uint16_t* title, uint16_t* body, uint32_t* config) {
    void* ok = 0;
    void* dialog = png_create_message(parent, title, body, 0, 0, &ok, config);
    if (!dialog)
        return;
    struct pnui_component* root = png_dialog_root(dialog);
    void* focus = ok;
    if (root) {
        /* The native message panel wraps the TextPane to its requested
         * size. Reserve its two 5 px side insets, 5 px top inset and the
         * separate OK row (25 px button and two 5 px insets). */
        enum {
            root_w = 318,
            root_h = 212,
            inset = 5,
            button_h = 25,
            pane_w = root_w - 2 * inset,
            pane_h = root_h - 3 * inset - button_h,
        };
        struct pnui_component* pane = root->child ? root->child->child : NULL;
        if (pane && pane->kind == 0x15fbcu) {
            png_minimum_size(pane, pane_w, pane_h);
            png_preferred_size(pane, pane_w, pane_h);
            focus = pane;
        }
        png_minimum_size(root, root_w, root_h);
        png_preferred_size(root, root_w, root_h);
    }
    png_dialog_focus(dialog, focus);
    png_dialog_run(dialog, 1);
    png_dialog_close(dialog);
}

/* Read the same packed guest version as the native DI service. 6.40.74
 * encodes major 6, minor 4, maintenance 0 and build 74. */
extern uint32_t pn_native_version(void);
__attribute__((target("thumb"))) static const uint16_t* pnui_version(uint16_t out[16],
                                                                     const uint16_t* unknown) {
    uint32_t v = pn_native_version();
    unsigned middle = (v >> 16) & 255u;
    if (!v || middle > 99)
        return unknown;
    unsigned minor = 0;
    while (middle >= 10) {
        middle -= 10;
        ++minor;
    }
    unsigned parts[] = {v >> 24, minor, middle, v & 65535u};
    uint16_t* dst = out;
    static const uint16_t divisors[] = {10000, 1000, 100, 10, 1};
    for (unsigned i = 0; i < 4; ++i) {
        if (i)
            *dst++ = '.';
        unsigned n = parts[i], written = 0;
        for (unsigned j = 0; j < 5; ++j) {
            unsigned digit = 0, d = divisors[j];
            while (n >= d) {
                n -= d;
                ++digit;
            }
            if (written || digit || d == 1) {
                *dst++ = '0' + digit;
                written = 1;
            }
        }
    }
    *dst = 0;
    return out;
}

extern uint32_t png_gc(void);
extern int png_width(uint32_t, int, const uint16_t*, int, int);

/* Keep the original ARM callback ABI. Thumb UI code fits the smaller
 * CM reservation without borrowing any further pages from the heap. */
#pragma GCC target("thumb")
#define PNUI_LINKED
#include "cm24_settings.h"

__attribute__((target("arm"))) void pnui_show(void* parent) {
    pnui_render(parent);
}
