/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_FWDSPEC_H
#define MACSSH_CLIENT_FWDSPEC_H

/*
 * What -L, -R and -D and their keywords give, taken as OpenSSH's
 * parse_forward() takes it (readconf.c): fields separated by ':',
 *
 *	[bind:]port:host:hostport	[bind:]port:path
 *	path:host:hostport		path:path		-L and -R
 *	[bind:]port			path			-D
 *	[bind:]port						-R, no target
 *
 * A field in [brackets] is taken as it is, as IPv6 addresses are
 * given. Elsewhere a backslash takes the next character as it is. A
 * field with a '/' in it, not after a backslash, is a Unix socket's
 * path. A port is a number or a service's name; 0, for the server to
 * choose one, is only for -R. Variables and tokens are not expanded
 * here.
 *
 * Stricter than OpenSSH: a path where a host belongs, an empty host to
 * connect to, a port with a sign or blanks, and a remote SOCKS forward
 * on a Unix socket (which OpenSSH takes but cannot serve) are refused.
 */

#include <netdb.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/un.h>

/* The longest host and path, as OpenSSH takes them. */
#define FWDSPEC_HOST_MAX	(NI_MAXHOST - 1)
#define FWDSPEC_PATH_MAX \
	(sizeof(((struct sockaddr_un *)0)->sun_path) - 1)
/*
 * Room for one as fwdspec_format() writes it: each end at worst a host
 * with every character escaped, a port and its colons, and a NUL.
 */
#define FWDSPEC_TEXT_SIZE	(2 * (2 * FWDSPEC_HOST_MAX + \
				      sizeof("[]:65535:")) + 1)

enum fwdspec_kind {
	FWDSPEC_LOCAL,		/* -L: listen here, connect there */
	FWDSPEC_REMOTE,		/* -R: listen there, connect here */
	FWDSPEC_DYNAMIC,	/* -D: SOCKS here, connect there */
	FWDSPEC_REMOTE_DYNAMIC,	/* -R with no target: SOCKS from there */
};

/* One end: a host and a port, or a Unix socket's path. */
struct fwdspec_end {
	/* Whether a host was given; for a listener "" is one. */
	bool has_host;
	char host[FWDSPEC_HOST_MAX + 1];
	char path[FWDSPEC_PATH_MAX + 1];	/* "" for a host and port */
	unsigned int port;
};

struct fwdspec {
	enum fwdspec_kind kind;
	struct fwdspec_end listen;
	struct fwdspec_end connect;	/* not for the SOCKS kinds */
};

/* Whether @k serves SOCKS, with no end to connect to of its own. */
static inline bool fwdspec_dynamic(enum fwdspec_kind k)
{
	return k == FWDSPEC_DYNAMIC || k == FWDSPEC_REMOTE_DYNAMIC;
}

/*
 * Take @s as a forward of @kind: 0, or -EINVAL with *@why saying what
 * is wrong if @why is not NULL. -R takes FWDSPEC_REMOTE, and then
 * FWDSPEC_REMOTE_DYNAMIC if that fails, as OpenSSH's ssh.c does.
 */
int fwdspec_parse(struct fwdspec *f, const char *s, enum fwdspec_kind kind,
		  const char **why);

/*
 * Write @f into @out, in the form fwdspec_parse() takes back: the
 * length, or -ENOSPC if @size is too small. FWDSPEC_TEXT_SIZE is
 * always enough.
 */
int fwdspec_format(const struct fwdspec *f, char *out, size_t size);

/* Whether @a and @b are the same forward, as given. */
bool fwdspec_equal(const struct fwdspec *a, const struct fwdspec *b);

#endif
