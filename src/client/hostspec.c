// SPDX-License-Identifier: GPL-3.0-or-later

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/config.h"
#include "client/hostspec.h"

#define ASCII_DEL	0x7f
#define DECIMAL		10
#define DIGITS		"0123456789"
/* The protocol of a service's name, for a port. */
#define SERVICE_PROTO	"tcp"

#define SCHEME		"ssh://"
/* What a host's name may end at, without brackets. */
#define HOST_ENDS	":/"
#define OPEN		'['
#define CLOSE		']'
#define PORT_MARK	':'
#define PATH_MARK	'/'
#define PARAM_MARK	";"
#define USER_MARK	'@'
#define LIST_MARK	','
/* Dropbear's marks of a port, the second its older one. */
#define HOP_PORT_MARKS	"^/"
/* What starts a name for a value in ProxyJump. */
#define TOKEN_MARK	'%'
/* An escaped byte in a URI: this and two hex digits. */
#define ESCAPE		'%'
#define ESCAPE_LEN	3
#define HEX_BASE	16
#define HEX_DIGITS	DIGITS "abcdefABCDEF"

long hostspec_port(const char *s)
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

/*
 * None of a shell's special characters, no blank, control or leading
 * '-' (OpenSSH's ssh_valid_hostname() and ssh_valid_ruser(),
 * CVE-2023-51385).
 */
bool hostspec_safe(const char *s, const char *also)
{
	if (!s[0] || s[0] == '-' || strpbrk(s, "'`\"$\\;&<>|(){}") ||
	    strpbrk(s, also))
		return false;

	for (; *s; s++) {
		if ((unsigned char)*s <= ' ' || *s == ASCII_DEL)
			return false;
	}

	return true;
}

/*
 * Undo a URI's escapes in @s, in place: false for a bad one or a NUL.
 * A + is one, as in RFC 3986; OpenSSH takes it for a blank.
 */
static bool unescape(char *s)
{
	char *out = s;

	while (*s) {
		char hex[ESCAPE_LEN];

		if (*s != ESCAPE) {
			*out++ = *s++;
			continue;
		}

		if (strspn(s + 1, HEX_DIGITS) < sizeof(hex) - 1)
			return false;

		snprintf(hex, sizeof(hex), "%s", s + 1);
		*out = strtoul(hex, NULL, HEX_BASE);
		if (!*out)
			return false;

		out++;
		s += ESCAPE_LEN;
	}

	*out = '\0';

	return true;
}

/*
 * Cut the host at *@s from what follows it, and take its brackets off:
 * @delim is the byte that ended it, or a NUL, and *@s what is after.
 */
static char *cut_host(char **s, char *delim)
{
	char *host = *s, *end;

	if (*host == OPEN) {
		host++;
		end = strchr(host, CLOSE);
		if (!end)
			return NULL;

		*end++ = '\0';
	} else {
		end = host + strcspn(host, HOST_ENDS);
	}

	*delim = *end;
	if (*delim && !strchr(HOST_ENDS, *delim))
		return NULL;

	if (*delim)
		*end++ = '\0';

	*s = end;

	return host;
}

/*
 * Check what was cut out, and keep it. @user may be NULL, and an empty
 * @port is none, also after its mark, as for OpenSSH.
 */
static int keep(struct hostspec *h, const char *user, const char *host,
		const char *port, const char **why)
{
	long v = *port ? hostspec_port(port) : 0;

	/* OpenSSH cuts a list at a #, and goes another way than it says. */
	if (user && !hostspec_safe(user, "#")) {
		*why = "not a user name macSSH takes";
		return -EINVAL;
	}

	if (!hostspec_safe(host, ",@#")) {
		*why = "not a host name macSSH takes";
		return -EINVAL;
	}

	if (v < 0 || (*port && !v)) {
		*why = "not a port";
		return -EINVAL;
	}

	h->port = v;
	h->host = strdup(host);
	h->user = user ? strdup(user) : NULL;

	return h->host && (h->user || !user) ? 0 : -ENOMEM;
}

/* Take @s apart, a copy to cut up: see hostspec_parse(). */
static int parse(struct hostspec *h, char *s, bool uri, const char **why)
{
	char *at, *host, *user = NULL, delim;

	/* A URI has any further @ of its user escaped. */
	at = uri ? strchr(s, USER_MARK) : strrchr(s, USER_MARK);
	if (at) {
		*at = '\0';
		user = s;
		s = at + 1;
	}

	/* As OpenSSH: a URI's parameters are passed over. */
	if (uri && user) {
		user[strcspn(user, PARAM_MARK)] = '\0';

		if (!unescape(user)) {
			*why = "not a user name macSSH takes";
			return -EINVAL;
		}
	}

	host = cut_host(&s, &delim);
	if (!host) {
		*why = "not a host name macSSH takes";
		return -EINVAL;
	}

	/* The only path a URI may have is the empty one. */
	if (uri && delim == PORT_MARK && *s && s[strlen(s) - 1] == PATH_MARK)
		s[strlen(s) - 1] = '\0';

	if (delim == PATH_MARK && (!uri || *s)) {
		*why = "a path where only a host belongs";
		return -EINVAL;
	}

	return keep(h, user, host, s, why);
}

int hostspec_parse(struct hostspec *h, const char *s, const char **why)
{
	bool uri = !strncmp(s, SCHEME, strlen(SCHEME));
	char *copy;
	int err;

	memset(h, 0, sizeof(*h));
	copy = strdup(uri ? s + strlen(SCHEME) : s);
	if (!copy)
		return -ENOMEM;

	err = parse(h, copy, uri, why);
	free(copy);

	return err;
}

void hostspec_free(struct hostspec *h)
{
	free(h->user);
	free(h->host);
	memset(h, 0, sizeof(*h));
}

int hostspec_from_last(struct hostspec *h, const char *list, size_t n,
		       const char **why)
{
	const char *end = list + strlen(list), *s;
	char *one;
	int err;

	memset(h, 0, sizeof(*h));

	for (;;) {
		s = end;

		while (s > list && s[-1] != LIST_MARK)
			s--;

		if (!n--)
			break;

		if (s == list)
			return 0;

		end = s - 1;
	}

	one = strndup(s, end - s);
	if (!one)
		return -ENOMEM;

	err = hostspec_parse(h, one, why);
	free(one);

	return err;
}

/* @s with each % doubled, as ProxyJump has names for them. */
static void print_plain(FILE *f, const char *s)
{
	for (; *s; s++) {
		if (*s == TOKEN_MARK)
			fputc(TOKEN_MARK, f);

		fputc(*s, f);
	}
}

/* @h as ProxyJump names it. */
static void print_jump(FILE *f, const struct hostspec *h)
{
	if (h->user) {
		print_plain(f, h->user);
		fputc(USER_MARK, f);
	}

	if (strchr(h->host, PORT_MARK)) {
		fputc(OPEN, f);
		print_plain(f, h->host);
		fputc(CLOSE, f);
	} else {
		print_plain(f, h->host);
	}

	if (h->port)
		fprintf(f, "%c%u", PORT_MARK, h->port);
}

/* One of the hosts, at @s, which is cut up. */
static int parse_hop(struct hostspec *h, char *s, const char **why)
{
	char *at = strrchr(s, USER_MARK), *host = s, *port;

	if (at) {
		*at = '\0';
		host = at + 1;
	}

	port = host + strcspn(host, HOP_PORT_MARKS);
	if (*port)
		*port++ = '\0';

	return keep(h, at ? s : NULL, host, port, why);
}

int hostspec_hops(struct hostspec *h, const char *s, char **jumps,
		  const char **why)
{
	char *copy = strdup(s), *hop = copy, *next;
	size_t size = 0;
	int err = 0;
	FILE *f;

	memset(h, 0, sizeof(*h));
	*jumps = NULL;
	f = open_memstream(jumps, &size);

	if (!copy || !f)
		err = -ENOMEM;

	for (; !err; hop = next) {
		next = strchr(hop, LIST_MARK);
		if (next)
			*next++ = '\0';

		err = parse_hop(h, hop, why);
		if (err || !next)
			break;

		if (hop != copy)
			fputc(LIST_MARK, f);

		print_jump(f, h);
		hostspec_free(h);
	}

	if (f && fclose(f) && !err)
		err = -ENOMEM;

	if (err || !size) {
		free(*jumps);
		*jumps = NULL;
	}

	free(copy);

	return err;
}
