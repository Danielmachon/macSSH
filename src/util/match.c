// SPDX-License-Identifier: GPL-3.0-or-later

#include <string.h>

#include "util/match.h"

bool match_pattern(const char *p, size_t plen, const char *s, bool fold)
{
	size_t pi = 0, si = 0, slen = strlen(s), star = 0, mark = 0;
	bool starred = false;

	while (si < slen) {
		char c = pi < plen ? p[pi] : '\0', d = s[si];

		if (fold) {
			c = match_lower(c);
			d = match_lower(d);
		}

		if (pi < plen && c == '*') {
			starred = true;
			star = pi++;
			mark = si;
		} else if (pi < plen && (c == '?' || c == d)) {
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

enum match_list match_list(const char *list, const char *s, bool fold)
{
	enum match_list found = MATCH_NONE;

	/* As OpenSSH's: nothing after the last comma is no pattern. */
	while (*list) {
		bool negated = *list == '!';
		size_t n;

		list += negated;
		n = strcspn(list, ",");
		if (n > MATCH_PATTERN_MAX)
			return MATCH_NONE;

		if (match_pattern(list, n, s, fold)) {
			if (negated)
				return MATCH_NEGATED;

			found = MATCH_FOUND;
		}

		list += n;
		if (*list == ',')
			list++;
	}

	return found;
}
