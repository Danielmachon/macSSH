/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_PROXYURL_H
#define MACSSH_CLIENT_PROXYURL_H

/*
 * A proxy as ProxyURL names it: KIND://[user[:password]@]host[:port],
 * where KIND is socks4, socks5 or http, or curl's socks4a or socks5h,
 * which mean the same here: names always go to the proxy as they are.
 */

#include <stddef.h>
#include <stdint.h>

#include "transport/proxy.h"

struct proxyurl {
	struct proxy_opts proxy;	/* its strings are in text */
	char *host;
	uint16_t port;
	char *text;
	size_t len;			/* of all of it */
};

/*
 * Read all of @s: 0, or an error, with @why saying what is wrong for
 * -EINVAL. To proxyurl_free() also after an error.
 */
int proxyurl_parse(struct proxyurl *u, const char *s, const char **why);

/* Wipes the user and the password. */
void proxyurl_free(struct proxyurl *u);

#endif
