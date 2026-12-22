/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_URI_H
#define MACSSH_CLIENT_URI_H

/*
 * Addresses written as URIs, ssh://user;params@host:port/path, as in
 * draft-ietf-secsh-scp-sftp-ssh-uri-04 and RFC 3986: all but the host
 * may be left out.
 */

struct uri {
	char *user;		/* decoded; NULL for none */
	char *params;		/* after a ;, A-Z a-z 0-9 - = and ,; or NULL */
	char *host;		/* an IPv6 address without its brackets */
	unsigned int port;	/* 0 for none */
	char *path;		/* decoded, no first /; NULL for none */
	char *buf;		/* what holds them */
};

/*
 * Take @text apart: 0, -ENOENT if it does not start with @scheme and
 * "://", -EINVAL if it does but is not written as above, or -ENOMEM. A
 * password after the user is refused: it has no place in an address.
 */
int uri_parse(struct uri *u, const char *scheme, const char *text);

/* Free what uri_parse() made; also if it failed, or @u is all zeros. */
void uri_free(struct uri *u);

#endif
