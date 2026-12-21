// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A forwarding spec, of the kind the first byte picks. What is taken
 * must be whole and within its limits, and what fwdspec_format()
 * writes of it must read back the same; a refusal must say why.
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "client/config.h"
#include "client/fwdspec.h"
#include "util/mem.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void check_end(const struct fwdspec_end *e, bool listen)
{
	assert(strlen(e->host) <= FWDSPEC_HOST_MAX);
	assert(strlen(e->path) <= FWDSPEC_PATH_MAX);
	assert(e->port <= CONFIG_PORT_MAX);

	/* A path came from a field with a '/', and has no host or port. */
	if (e->path[0]) {
		assert(strchr(e->path, '/'));
		assert(!e->has_host && !e->host[0] && !e->port);
	}

	/* Only a listener's host may be empty, meaning every address. */
	if (!listen && !e->path[0])
		assert(e->has_host && e->host[0] && e->port);
}

static void check(const struct fwdspec *f)
{
	char text[FWDSPEC_TEXT_SIZE], again[FWDSPEC_TEXT_SIZE];
	struct fwdspec g;
	int n;

	check_end(&f->listen, true);

	if (fwdspec_dynamic(f->kind))
		assert(!f->connect.has_host && !f->connect.path[0] &&
		       !f->connect.port);
	else
		check_end(&f->connect, false);

	if (f->kind == FWDSPEC_LOCAL || f->kind == FWDSPEC_DYNAMIC)
		assert(f->listen.path[0] || f->listen.port);

	n = fwdspec_format(f, text, sizeof(text));
	assert(n > 0 && (size_t)n == strlen(text));
	assert(fwdspec_parse(&g, text, f->kind, NULL) == 0);
	assert(fwdspec_equal(f, &g));

	/* One byte short, for the NUL. */
	assert(fwdspec_format(f, again, n) == -ENOSPC);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const enum fwdspec_kind kinds[] = {
		FWDSPEC_LOCAL, FWDSPEC_REMOTE, FWDSPEC_DYNAMIC,
		FWDSPEC_REMOTE_DYNAMIC,
	};
	const char *why = NULL;
	struct fwdspec f;
	char *s;
	int err;

	if (!size)
		return 0;

	s = malloc(size);
	if (!s)
		return 0;

	memcpy(s, data + 1, size - 1);
	s[size - 1] = '\0';
	err = fwdspec_parse(&f, s, kinds[data[0] % ARRAY_SIZE(kinds)], &why);
	if (err) {
		assert(err == -EINVAL && why && *why);
	} else {
		assert(f.kind == kinds[data[0] % ARRAY_SIZE(kinds)]);
		check(&f);
	}

	free(s);

	return 0;
}
