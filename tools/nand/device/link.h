/* SPDX-License-Identifier: MIT */
#ifndef PN_CAPTURE_LINK_H
#define PN_CAPTURE_LINK_H

#include <stdint.h>

typedef void* handle;
int link_available(uint32_t os_word);
uint32_t link_max(handle connection);
handle nn_create(void);
int16_t nn_destroy(handle operation);
int16_t nn_first(handle operation);
int16_t nn_next(handle operation, handle* node);
int16_t nn_end(handle operation);
int16_t nn_open(handle node, uint32_t service, handle* connection);
int16_t nn_close(handle connection);
int16_t nn_send(handle connection, const void* data, uint32_t bytes);
int16_t nn_recv(handle connection, uint32_t timeout_ms, void* data, uint32_t bytes,
                uint32_t* received);
void* nd_malloc(unsigned bytes);
void nd_free(void* data);
void nd_dialog(int zero, const void* title, const void* message, const char** options);
#ifndef PN_CM
unsigned available(unsigned id);
#endif
unsigned nd_interrupts(unsigned mask);
#endif
