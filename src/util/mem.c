// SPDX-License-Identifier: GPL-3.0-or-later

#include <string.h>

#include "util/mem.h"

void mem_wipe(void *p, size_t n)
{
	if (p)
		explicit_bzero(p, n);
}
