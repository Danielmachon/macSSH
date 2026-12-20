/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_MATCH_H
#define MACSSH_UTIL_MATCH_H

/*
 * Host name patterns as OpenSSH matches them in known_hosts and in
 * Host lines of its config: * matches any run of characters, ? any one
 * character, and nothing else is special.
 */

#include <stdbool.h>
#include <stddef.h>

static inline char match_lower(char c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

/*
 * Whether @s matches the pattern of @plen bytes at @p, ignoring ASCII
 * case if @fold.
 */
bool match_pattern(const char *p, size_t plen, const char *s, bool fold);

#endif
