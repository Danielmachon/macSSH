// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A proxy's URL. One that is taken must be one that can be used, and
 * for another it must be said why.
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "client/proxyurl.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *s = malloc(size + 1);
	const char *why = NULL;
	struct proxyurl u;
	int err;

	assert(s);
	memcpy(s, data, size);
	s[size] = '\0';
	err = proxyurl_parse(&u, s, &why);
	assert(!err || (err == -EINVAL && why));

	if (!err)
		assert(u.host && *u.host && u.port &&
		       proxy_login_ok(&u.proxy));

	proxyurl_free(&u);
	free(s);

	return 0;
}
