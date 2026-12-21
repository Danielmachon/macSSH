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

/* The longest pattern OpenSSH's match_pattern_list() takes. */
#define MATCH_PATTERN_MAX	1022

/* What match_list() found. */
enum match_list {
	MATCH_NONE,	/* no pattern matched */
	MATCH_FOUND,	/* one matched, and no !pattern */
	MATCH_NEGATED,	/* a !pattern matched */
};

static inline char match_lower(char c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

/*
 * Whether @s matches the pattern of @plen bytes at @p, ignoring ASCII
 * case if @fold.
 */
bool match_pattern(const char *p, size_t plen, const char *s, bool fold);

/*
 * Match @s against the comma-separated patterns of @list, as OpenSSH's
 * match_pattern_list() does: a pattern after ! that matches is
 * MATCH_NEGATED whatever else matches, and a list with a pattern
 * longer than MATCH_PATTERN_MAX matches nothing.
 */
enum match_list match_list(const char *list, const char *s, bool fold);

#endif
