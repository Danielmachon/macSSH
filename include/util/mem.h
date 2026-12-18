/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_MEM_H
#define MACSSH_UTIL_MEM_H

#include <stddef.h>

#define ARRAY_SIZE(a)	(sizeof(a) / sizeof((a)[0]))

/* Overwrite @n bytes at @p with zeros; never optimised away. */
void mem_wipe(void *p, size_t n);

#endif
