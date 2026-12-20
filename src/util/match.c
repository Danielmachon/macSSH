// SPDX-License-Identifier: GPL-3.0-or-later

#include <string.h>

#include "util/match.h"

bool match_pattern(const char *p, size_t plen, const char *s)
{
	size_t pi = 0, si = 0, slen = strlen(s), star = 0, mark = 0;
	bool starred = false;

	while (si < slen) {
		char c = pi < plen ? match_lower(p[pi]) : '\0';

		if (pi < plen && c == '*') {
			starred = true;
			star = pi++;
			mark = si;
		} else if (pi < plen && (c == '?' || c == match_lower(s[si]))) {
			pi++;
			si++;
		} else if (starred) {
			/* Let the last * take one more character. */
			pi = star + 1;
			si = ++mark;
		} else {
			return false;
		}
	}
	while (pi < plen && p[pi] == '*')
		pi++;

	return pi == plen;
}
