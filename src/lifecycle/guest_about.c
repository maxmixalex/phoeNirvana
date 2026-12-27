/* SPDX-License-Identifier: MIT
 * Both editions use the 6.4 text view, its native focus/OK handling and the
 * seven localized lines produced by cm24_settings.h. The stock message helper
 * asks for a narrow scrollable box. Size only this instance before showing it.
 */
#include <stdint.h>

/* The guest linker binds the matching UI entry points for the OS edition. */
extern void* png_create_message(void* parent, const uint16_t* title, const uint16_t* body,
                                unsigned icon, unsigned flags, void** ok, uint32_t* config);
extern void* png_dialog_root(void* dialog);
extern void png_minimum_size(void* view, unsigned width, unsigned height);
extern void png_preferred_size(void* view, unsigned width, unsigned height);
extern int png_dialog_focus(void* dialog, void* control);
extern int png_dialog_run(void* dialog, unsigned modal);
extern int png_dialog_close(void* dialog);

void pnui_about_dialog(void* parent, const uint16_t* title, uint16_t* body, uint32_t* config) {
    /* The 6.4 CJK face advances 23 pixels. Drop the spacer line in the
     * caller's temporary text so the project URL stays above the button. */
    for (uint16_t* p = body; *p; ++p) {
        if (p[0] == '\n' && p[1] == '\n') {
            do {
                p[0] = p[1];
            } while (*p++);
            break;
        }
    }
    void* ok = 0;
    void* dialog = png_create_message(parent, title, body, 0, 0, &ok, config);
    if (!dialog)
        return;
    void* root = png_dialog_root(dialog);
    if (root) {
        /* Leave the native title and the one-pixel frame outside the content
         * area. The text view retains scrolling for larger accessibility fonts. */
        png_minimum_size(root, 318, 212);
        png_preferred_size(root, 318, 212);
    }
    png_dialog_focus(dialog, ok);
    png_dialog_run(dialog, 1);
    png_dialog_close(dialog);
}

#if !PN_GUEST_CAS
/* The CAS module already supplies pnui_about_model using the CM identity
 * service. The CX profile has a borrowed, terminated model token in PNUI.
 * Only Handheld Status > About uses it. Keep the product query untouched. */
extern const uint16_t pnui_model_token[];
const uint16_t* pnui_about_model(void) {
    return pnui_model_token;
}
#endif
