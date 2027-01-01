// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/expand.h"

/* How much an expansion's room grows when it runs out. */
#define EXPAND_GROWTH	2

static const char *token(const struct tokens *t, char k)
{
	if (!strchr(t->allowed, k))
		return NULL;

	switch (k) {
	case 'h':
		return t->h;
	case 'n':
		return t->n;
	case 'p':
		return t->p;
	case 'r':
		return t->r;
	}

	return NULL;
}

int expand(struct config *c, const char *what, char **s,
	   const struct tokens *t)
{
	size_t len = 0, cap = strlen(*s) + 1;
	char *out = malloc(cap);

	if (!out)
		return -ENOMEM;

	for (const char *p = *s; *p; p++) {
		const char *add = p;
		size_t n = 1;

		if (*p == '%') {
			add = p[1] == '%' ? "%" : token(t, p[1]);
			if (!add) {
				free(out);
				return config_error(c, "%s: unknown token "
						    "%%%.1s", what, p + 1);
			}

			n = strlen(add);
			p++;
		}

		if (len + n + 1 > cap) {
			char *more;

			cap = EXPAND_GROWTH * (len + n + 1);
			more = realloc(out, cap);

			if (!more) {
				free(out);
				return -ENOMEM;
			}

			out = more;
		}

		memcpy(out + len, add, n);
		len += n;
	}

	out[len] = '\0';
	free(*s);
	*s = out;

	return 0;
}

int expand_home(struct config *c, char **path, const char *home)
{
	char *p = *path, *out;

	if (p[0] != '~')
		return 0;

	if (p[1] && p[1] != '/')
		return config_error(c, "%s: ~user is not taken", p);

	if (asprintf(&out, "%s%s", home, p + 1) < 0)
		return -ENOMEM;

	free(p);
	*path = out;

	return 0;
}
