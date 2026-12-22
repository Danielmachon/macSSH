// SPDX-License-Identifier: GPL-3.0-or-later

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/config.h"
#include "client/fwdspec.h"

#define DECIMAL		10
#define SEP		':'
#define ESCAPE		'\\'
#define OPEN		'['
#define CLOSE		']'
#define PATH_MARK	'/'
/* The protocol of a service's name, for a port. */
#define SERVICE_PROTO	"tcp"
#define DIGITS		"0123456789"

/* A spec has at most four fields: bind, port, host, hostport. */
enum { FIRST, SECOND, THIRD, FOURTH, FIELDS_MAX };
/* What each count of fields means, as OpenSSH's parse_forward(). */
enum { ONE_FIELD = 1, TWO_FIELDS, THREE_FIELDS, FOUR_FIELDS };

struct field {
	const char *arg;
	bool path;
};

/*
 * The next field at *@p, cut out in place as OpenSSH's
 * parse_fwd_field() does: 1 for one, 0 at the end, -EINVAL. Stricter:
 * a backslash at the very end is refused even where OpenSSH's memmove
 * leaves an empty last field that it then takes for no field.
 */
static int next_field(char **p, struct field *f, const char **why)
{
	char *s = *p, *end;

	if (!s || !*s) {
		*p = NULL;
		return 0;
	}

	f->path = false;

	if (*s == OPEN) {
		end = strchr(s + 1, CLOSE);
		if (!end || (end[1] != SEP && end[1])) {
			*why = "a [ without its ] at the end of the field";
			return -EINVAL;
		}

		*end = '\0';
		f->arg = s + 1;
		f->path = strchr(f->arg, PATH_MARK);
		*p = end + 1 + (end[1] == SEP);
		return 1;
	}

	for (end = s; *end && *end != SEP; end++) {
		/* What follows is taken as it is: a '/' then makes no path. */
		if (*end == ESCAPE) {
			memmove(end, end + 1, strlen(end + 1) + 1);

			if (!*end) {
				*why = "a backslash at the end";
				return -EINVAL;
			}
		} else if (*end == PATH_MARK) {
			f->path = true;
		}
	}

	f->arg = s;
	*p = end + (*end == SEP);
	*end = '\0';

	return 1;
}

/*
 * A port, as OpenSSH's a2port(): a number up to CONFIG_PORT_MAX or a
 * service's name. -1 for neither.
 */
static long port_of(const char *s)
{
	struct servent *se;
	unsigned long v;

	if (!*s)
		return -1;

	if (strspn(s, DIGITS) == strlen(s)) {
		errno = 0;
		v = strtoul(s, NULL, DECIMAL);
		return errno || v > CONFIG_PORT_MAX ? -1 : (long)v;
	}

	/* Its port is the one integer it gives in network order. */
	se = getservbyname(s, SERVICE_PROTO);
	if (!se)
		return -1;

	return ntohs((uint16_t)se->s_port);
}

/* A field as a host: not a path, and no longer than OpenSSH takes. */
static int set_host(struct fwdspec_end *e, const struct field *f,
		    const char **why)
{
	if (f->path) {
		*why = "a Unix socket's path where a host belongs";
		return -EINVAL;
	}

	if (strlen(f->arg) > FWDSPEC_HOST_MAX) {
		*why = "the host name is too long";
		return -EINVAL;
	}

	strcpy(e->host, f->arg);
	e->has_host = true;

	return 0;
}

static int set_path(struct fwdspec_end *e, const struct field *f,
		    const char **why)
{
	if (strlen(f->arg) > FWDSPEC_PATH_MAX) {
		*why = "the Unix socket's path is too long";
		return -EINVAL;
	}

	strcpy(e->path, f->arg);

	return 0;
}

static int set_port(struct fwdspec_end *e, const struct field *f,
		    const char **why)
{
	long port = port_of(f->arg);

	if (port < 0) {
		*why = "a port must be a number up to 65535 or a service's "
		       "name";
		return -EINVAL;
	}

	e->port = port;

	return 0;
}

static int set_host_port(struct fwdspec_end *e, const struct field *host,
			 const struct field *port, const char **why)
{
	int err = set_host(e, host, why);

	if (!err)
		err = set_port(e, port, why);

	return err;
}

/* A listener's end and a target's end, from @n fields at @a. */
static int fill(struct fwdspec *f, const struct field *a, int n,
		const char **why)
{
	struct fwdspec_end *l = &f->listen, *c = &f->connect;

	switch (n) {
	case ONE_FIELD:
		/* -D and remote SOCKS: a port, or a path to listen on. */
		if (a[FIRST].path)
			return set_path(l, &a[FIRST], why);

		return set_port(l, &a[FIRST], why);
	case TWO_FIELDS:
		if (a[FIRST].path && a[SECOND].path)
			return set_path(l, &a[FIRST], why) ?:
			       set_path(c, &a[SECOND], why);

		if (a[SECOND].path)
			return set_port(l, &a[FIRST], why) ?:
			       set_path(c, &a[SECOND], why);

		return set_host_port(l, &a[FIRST], &a[SECOND], why);
	case THREE_FIELDS:
		if (a[FIRST].path)
			return set_path(l, &a[FIRST], why) ?:
			       set_host_port(c, &a[SECOND], &a[THIRD], why);

		if (a[THIRD].path)
			return set_host_port(l, &a[FIRST], &a[SECOND], why) ?:
			       set_path(c, &a[THIRD], why);

		return set_port(l, &a[FIRST], why) ?:
		       set_host_port(c, &a[SECOND], &a[THIRD], why);
	case FOUR_FIELDS:
		return set_host_port(l, &a[FIRST], &a[SECOND], why) ?:
		       set_host_port(c, &a[THIRD], &a[FOURTH], why);
	}

	*why = "no forward given";

	return -EINVAL;
}

/* What OpenSSH checks once the fields are taken, and ours. */
static int check(const struct fwdspec *f, int n, const char **why)
{
	const struct fwdspec_end *l = &f->listen, *c = &f->connect;
	bool remote = f->kind == FWDSPEC_REMOTE ||
		      f->kind == FWDSPEC_REMOTE_DYNAMIC;

	if (fwdspec_dynamic(f->kind) && n != ONE_FIELD && n != TWO_FIELDS) {
		*why = "a SOCKS forward takes [bind:]port or a path";
		return -EINVAL;
	}

	if (fwdspec_dynamic(f->kind) && c->path[0]) {
		*why = "a SOCKS forward has no target";
		return -EINVAL;
	}

	if (!fwdspec_dynamic(f->kind) && !c->path[0]) {
		if (!c->has_host)
			*why = "no target to connect to";
		else if (!c->host[0])
			*why = "no host to connect to";
		else if (!c->port)
			*why = "no port to connect to";

		/* A host not given is empty. */
		if (!c->host[0] || !c->port)
			return -EINVAL;
	}

	if (!l->path[0] && !l->port && !remote) {
		*why = "port 0, for the server to choose, is only for -R";
		return -EINVAL;
	}

	/* OpenSSH would connect to a host called "socks" for it. */
	if (f->kind == FWDSPEC_REMOTE_DYNAMIC && l->path[0]) {
		*why = "a remote SOCKS forward cannot listen on a Unix socket";
		return -EINVAL;
	}

	return 0;
}

int fwdspec_parse(struct fwdspec *f, const char *s, enum fwdspec_kind kind,
		  const char **why)
{
	const char *reason = "not a forward";
	struct field a[FIELDS_MAX];
	int n = 0, ret = 0;
	char *copy, *p;

	memset(f, 0, sizeof(*f));
	f->kind = kind;

	/* As OpenSSH: leading blanks are no part of it. */
	while (isspace((unsigned char)*s))
		s++;

	copy = strdup(s);
	if (!copy)
		return -ENOMEM;

	p = copy;
	while (n < FIELDS_MAX && (ret = next_field(&p, &a[n], &reason)) > 0)
		n++;

	/* Four taken: what is left must be nothing. */
	if (ret > 0)
		ret = 0;

	if (!ret && p && *p) {
		reason = "more than four fields";
		ret = -EINVAL;
	}

	if (!ret)
		ret = fill(f, a, n, &reason);

	if (!ret)
		ret = check(f, n, &reason);

	free(copy);

	if (ret) {
		memset(f, 0, sizeof(*f));

		if (why)
			*why = reason;
	}

	return ret;
}

/* Where fwdspec_format() writes, and whether it ran out of room. */
struct out {
	char *s;
	size_t size, len;
	bool full;
};

static void put(struct out *o, char c)
{
	if (o->len + 1 >= o->size) {
		o->full = true;
		return;
	}

	o->s[o->len++] = c;
	o->s[o->len] = '\0';
}

/*
 * A field that reads back as @s: in brackets if it has a colon and
 * brackets can hold it, else with a backslash before each character
 * that would end it, make a host a path, or start brackets or blanks.
 */
static void put_field(struct out *o, const char *s, bool path, bool first)
{
	bool brackets = strchr(s, SEP) && !strchr(s, CLOSE) &&
			(path || !strchr(s, PATH_MARK));

	if (brackets) {
		put(o, OPEN);

		while (*s)
			put(o, *s++);

		put(o, CLOSE);
		return;
	}

	for (const char *p = s; *p; p++) {
		bool lead = p == s;

		if (*p == SEP || *p == ESCAPE || (!path && *p == PATH_MARK) ||
		    (lead && *p == OPEN) ||
		    (lead && first && isspace((unsigned char)*p)))
			put(o, ESCAPE);

		put(o, *p);
	}
}

static void put_port(struct out *o, unsigned int port)
{
	char digits[CONFIG_PORT_SIZE];

	if (snprintf(digits, sizeof(digits), "%u", port) >=
	    (int)sizeof(digits)) {
		o->full = true;
		return;
	}

	for (const char *d = digits; *d; d++)
		put(o, *d);
}

static void put_end(struct out *o, const struct fwdspec_end *e, bool first)
{
	if (e->path[0]) {
		put_field(o, e->path, true, first);
		return;
	}

	if (e->has_host) {
		put_field(o, e->host, false, first);
		put(o, SEP);
	}

	put_port(o, e->port);
}

int fwdspec_format(const struct fwdspec *f, char *out, size_t size)
{
	struct out o = { .s = out, .size = size };

	if (!size)
		return -ENOSPC;

	out[0] = '\0';
	put_end(&o, &f->listen, true);

	if (!fwdspec_dynamic(f->kind)) {
		put(&o, SEP);
		put_end(&o, &f->connect, false);
	}

	if (o.full)
		return -ENOSPC;

	return o.len;
}

static bool end_equal(const struct fwdspec_end *a, const struct fwdspec_end *b)
{
	return a->has_host == b->has_host && a->port == b->port &&
	       !strcmp(a->host, b->host) && !strcmp(a->path, b->path);
}

bool fwdspec_equal(const struct fwdspec *a, const struct fwdspec *b)
{
	return a->kind == b->kind && end_equal(&a->listen, &b->listen) &&
	       (fwdspec_dynamic(a->kind) || end_equal(&a->connect,
						      &b->connect));
}
