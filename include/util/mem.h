/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_MEM_H
#define MACSSH_UTIL_MEM_H

#include <stddef.h>

/* Overwrite @n bytes at @p with zeros; never optimised away. */
void mem_wipe(void *p, size_t n);

#endif
