// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * CanonicalizeHostname, as OpenSSH's resolve_canonicalize() does it: a
 * short name is looked up in each of CanonicalDomains, and the first one
 * that is there is the host's name, or that name's CNAME where
 * CanonicalizePermittedCNAMEs lets it.
 */

#define _GNU_SOURCE	/* asprintf, EAI_NODATA */

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/canonical.h"
#include "util/log.h"
#include "util/match.h"

#define DIGITS			"0123456789"
#define LETTERS			"abcdefghijklmnopqrstuvwxyz" \
				"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
/* A _ is not a host's, but common. */
#define DOMAIN_START_CHARS	LETTERS DIGITS "_"
#define DOMAIN_CHARS		DOMAIN_START_CHARS "-."
/* A list of domains or rules that is empty, as config.c keeps it. */
#define NONE			"none"

bool canonical_valid_domain(const char *name)
{
	return *name && strchr(DOMAIN_START_CHARS, *name) &&
	       !name[strspn(name, DOMAIN_CHARS)] && !strstr(name, "..");
}

/* What cannot be a name, though it may be no address either. */
static bool looks_like_address(const char *s)
{
	return strpbrk(s, ":%") || !s[strspn(s, DIGITS ".")];
}

static bool ends_with_dot(const char *name)
{
	size_t n = strlen(name);

	return n && name[n - 1] == '.';
}

/* Without the dot that ends a full name. */
static void drop_last_dot(char *name)
{
	if (ends_with_dot(name))
		name[strlen(name) - 1] = '\0';
}

/*
 * Whether there is a host @name, and what it is an alias for: *@cname,
 * NULL if for none that is a domain's name.
 */
static int look_up(const char *name, bool *found, char **cname)
{
	const struct addrinfo hints = {
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_CANONNAME,
	};
	struct addrinfo *ai;
	int err = 0, r;

	*cname = NULL;

	r = getaddrinfo(name, NULL, &hints, &ai);

	*found = !r;

	if (r == EAI_NONAME || r == EAI_NODATA)
		log_debug("%s: %s", name, gai_strerror(r));
	else if (r)
		log_warn("cannot look up %s: %s", name, gai_strerror(r));

	if (r)
		return 0;

	if (ai->ai_canonname && canonical_valid_domain(ai->ai_canonname)) {
		*cname = strdup(ai->ai_canonname);
		if (*cname)
			drop_last_dot(*cname);
		else
			err = -ENOMEM;
	}

	freeaddrinfo(ai);

	return err;
}

/* Whether CanonicalizePermittedCNAMEs has any: none stands alone. */
static bool has_rules(const struct config_list *rules)
{
	return rules->n && strcmp(rules->item[0], NONE);
}

/* Whether a "sources:targets" of CanonicalizePermittedCNAMEs has both. */
static int permits(const char *rule, const char *host, const char *cname,
		   bool *yes)
{
	const char *targets = strchr(rule, ':');
	char *sources;

	*yes = false;

	/* The only one without a : is none. */
	if (!targets)
		return 0;

	sources = strndup(rule, targets - rule);
	if (!sources)
		return -ENOMEM;

	*yes = match_list(sources, host, true) == MATCH_FOUND &&
	       match_list(targets + 1, cname, true) == MATCH_FOUND;
	free(sources);

	return 0;
}

/* Take @cname, which is freed or kept, for *@host if it is permitted. */
static int follow(struct config *c, char **host, char *cname)
{
	const struct config_list *rules = &c->permitted_cnames;
	bool yes = false;
	int err = 0;

	for (size_t i = 0; cname && !err && !yes && i < rules->n; i++)
		err = permits(rules->item[i], *host, cname, &yes);

	if (!yes) {
		free(cname);
		return err;
	}

	log_debug("%s is an alias of %s", *host, cname);

	for (char *p = cname; *p; p++)
		*p = match_lower(*p);

	free(*host);
	*host = cname;

	return 0;
}

/* Connect to what @name is looked up as, and not to another host. */
static int found_by(struct config *c, const char *name)
{
	free(c->lookup_name);
	c->lookup_name = strdup(name);

	return c->lookup_name ? 0 : -ENOMEM;
}

/* Take @full, which ends with a dot, for *@host if there is such a host. */
static int try_full(struct config *c, char **host, const char *full,
		    bool *found)
{
	char *cname, *name;
	int err;

	err = look_up(full, found, &cname);
	if (err || !*found)
		return err;

	name = strdup(full);
	if (!name) {
		free(cname);
		return -ENOMEM;
	}

	drop_last_dot(name);
	log_debug("the full name of %s is %s", *host, name);

	/* @full may be *@host. */
	err = found_by(c, full);
	free(*host);
	*host = name;

	if (err) {
		free(cname);
		return err;
	}

	return follow(c, host, cname);
}

/* Look for *@host in each domain, or on its own if it is a full name. */
static int try_domains(struct config *c, char **host, bool *found)
{
	const struct config_list *domains = &c->canonical_domains;
	int err = 0;

	if (ends_with_dot(*host))
		return try_full(c, host, *host, found);

	for (size_t i = 0; !err && !*found && i < domains->n; i++) {
		char *full;

		if (!strcmp(domains->item[i], NONE))
			break;

		if (asprintf(&full, "%s.%s.", *host, domains->item[i]) < 0)
			return -ENOMEM;

		err = try_full(c, host, full, found);
		free(full);
	}

	return err;
}

static int count_dots(const char *s)
{
	int n = 0;

	for (; *s; s++)
		n += *s == '.';

	return n;
}

int canonical_name(struct config *c, char **host)
{
	int max_dots = c->canonicalize_max_dots, err;
	bool found = false;
	char *cname;

	if (max_dots == CONFIG_UNSET)
		max_dots = CONFIG_MAX_DOTS_DEFAULT;

	/* What a proxy is given it may look up otherwise than we do. */
	if (looks_like_address(*host) ||
	    c->canonicalize_hostname < CONFIG_CANONICAL_YES ||
	    (c->canonicalize_hostname == CONFIG_CANONICAL_YES &&
	     c->proxy_command))
		return 0;

	if (count_dots(*host) <= max_dots || ends_with_dot(*host)) {
		err = try_domains(c, host, &found);
		if (err || found)
			return err;

		if (!c->canonicalize_fallback_local)
			return config_error(c, "%s is in none of "
					    "CanonicalDomains", *host);
	}

	/* As it is, by the system's rules, only for what it is an alias of. */
	if (!has_rules(&c->permitted_cnames))
		return 0;

	err = look_up(*host, &found, &cname);
	if (!err && found)
		err = found_by(c, *host);

	if (err) {
		free(cname);
		return err;
	}

	return follow(c, host, cname);
}
