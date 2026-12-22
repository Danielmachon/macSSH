/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_HOSTSPEC_H
#define MACSSH_CLIENT_HOSTSPEC_H

/*
 * A host with a user and a port, as -J and ProxyJump name one, read as
 * OpenSSH reads it: [user@]host[:port], or ssh://[user@]host[:port].
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct hostspec {
	char *user;		/* NULL if none is named */
	char *host;		/* without an IPv6 address's brackets */
	uint16_t port;		/* 0 if none is named */
};

/*
 * Read all of @s: 0, or an error, with @why saying what is wrong for
 * -EINVAL. The host and user are ones that hostspec_safe() takes. To
 * hostspec_free() also after an error.
 */
int hostspec_parse(struct hostspec *h, const char *s, const char **why);
void hostspec_free(struct hostspec *h);

/*
 * The same for one of the hosts in @list, with commas between: the @n'th
 * from the last. @h has no host if there are fewer.
 */
int hostspec_from_last(struct hostspec *h, const char *list, size_t n,
		       const char **why);

/*
 * A port, as OpenSSH's a2port(): a number up to 65535 or the name of a
 * TCP service, else -1.
 */
long hostspec_port(const char *s);

/*
 * Whether @s can be a host's or a user's name in a command line that a
 * shell reads, as OpenSSH's valid_hostname() has it: not empty, not
 * like an option, and nothing special to a shell nor any byte of @also.
 */
bool hostspec_safe(const char *s, const char *also);

/*
 * Undo a URI's escapes in @s, in place: false for a bad one or a NUL.
 * A + is one, as in RFC 3986; OpenSSH takes it for a blank.
 */
bool hostspec_unescape(char *s);

#endif
