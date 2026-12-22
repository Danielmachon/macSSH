// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/explain.h"
#include "client/hostkeys.h"
#include "client/hostspec.h"
#include "client/jump.h"
#include "client/login.h"
#include "client/loop.h"
#include "client/tunnel.h"
#include "util/log.h"

/* "Port " and a port number. */
#define PORT_OPT_SIZE	(sizeof("Port ") - 1 + CONFIG_PORT_SIZE)

struct hop {
	struct hostspec name;	/* as ProxyJump names it */
	struct config cfg;
	struct conn c;
	struct loop l;
	struct hostkeys hk;
	bool open;		/* c and l are in use */
};

/* The last host before the destination first, as they are found. */
struct jump {
	struct hop *hop[JUMP_MAX];
	size_t n;
	bool refused;
};

/* Add the hosts that @cfg, the configuration of @host, names. */
static int add_hops(struct jump *j, struct config *cfg, const char *host)
{
	for (size_t n = 0; ; n++) {
		struct hostspec name;
		struct hop *h;
		int err;

		err = config_jump(cfg, host, n, &name);
		if (err)
			log_err("%s: %s", host, config_strerror(cfg, err));

		if (err || !name.host) {
			hostspec_free(&name);
			return err;
		}

		if (j->n == JUMP_MAX) {
			log_err("%s: more than %d jump hosts on the way", host,
				JUMP_MAX);
			hostspec_free(&name);
			return -E2BIG;
		}

		h = calloc(1, sizeof(*h));
		if (!h) {
			log_err("%s: %s", host, strerror(ENOMEM));
			hostspec_free(&name);
			return -ENOMEM;
		}

		h->name = name;
		config_init(&h->cfg);
		j->hop[j->n++] = h;
	}
}

/* Read the configuration of @h. */
static int configure(struct hop *h, const struct config_source *src)
{
	char port[PORT_OPT_SIZE];
	int err = 0;

	if (h->name.port) {
		snprintf(port, sizeof(port), "Port %u", h->name.port);
		err = config_option(&h->cfg, port);
	}

	if (!err)
		err = config_load(&h->cfg, src, h->name.host, h->name.user);

	if (err)
		log_err("jump host %s: %s", h->name.host,
			config_strerror(&h->cfg, err));

	return err;
}

/* Whether @h is @host with the port and user of @cfg. */
static bool is_host(const struct hop *h, const char *host,
		    const struct config *cfg)
{
	return !strcmp(h->name.host, host) && h->cfg.port == cfg->port &&
	       !strcmp(h->cfg.user, cfg->user);
}

/*
 * Find the hosts on the way to @host, whose configuration is @cfg. Each
 * is reached through the one named before it; only the first may name
 * another way in its own configuration, and then the same goes for that.
 */
static int plan(struct jump *j, struct config *cfg, const char *host,
		const struct config_source *src)
{
	int err;

	err = add_hops(j, cfg, host);

	for (size_t i = 0; !err && i < j->n; i++) {
		struct hop *h = j->hop[i];
		bool back;

		err = configure(h, src);
		if (err)
			break;

		/* Here again, it would lead here for ever. */
		back = is_host(h, host, cfg);

		for (size_t k = 0; !back && k < i; k++)
			back = is_host(h, j->hop[k]->name.host,
				       &j->hop[k]->cfg);

		if (back) {
			log_err("jump host %s: the way there goes through "
				"itself", h->name.host);
			return -ELOOP;
		}

		if (i + 1 == j->n)
			err = add_hops(j, &h->cfg, h->name.host);
	}

	return err;
}

/* Connect to @h over @via, or on its own if that is NULL, and log in. */
static int open_hop(struct jump *j, struct hop *h, struct transport *via,
		    const struct jump_opts *o)
{
	struct conn_opts co = o->conn;
	int err;

	co.transport = via;

	if (co.probe) {
		co.probe = false;
		h->cfg.strict = CONFIG_STRICT_YES;
		h->cfg.update_host_keys = 0;
	}

	h->open = true;
	err = conn_open(&h->c, &h->cfg, &co);
	loop_init(&h->l, &h->c);

	if (!err)
		err = conn_keyed(&h->c);

	if (err) {
		conn_explain(&h->c, err);
		j->refused = conn_refused(&h->c, err);
		return err;
	}

	conn_verdict(&h->c);

	return login_explained(&h->c);
}

/* The host keys @h may list, and the way through it to @next. */
static int lead_on(struct hop *h, const struct config *next,
		   struct transport **t)
{
	int err;

	err = hostkeys_watch(&h->hk, &h->l);
	if (!err)
		err = transport_tunnel_new(t, &h->l, next->host_name,
					   next->port);

	if (err)
		log_err("jump host %s: %s", h->name.host, strerror(-err));

	return err;
}

int jump_open(struct jump **jp, struct config *cfg, const char *host,
	      const struct jump_opts *o, struct transport **t)
{
	struct jump *j;
	int err;

	*t = NULL;
	*jp = calloc(1, sizeof(**jp));
	j = *jp;
	if (!j) {
		log_err("%s", strerror(ENOMEM));
		return -ENOMEM;
	}

	err = plan(j, cfg, host, o->src);

	for (size_t i = j->n; !err && i--;) {
		const struct config *next = i ? &j->hop[i - 1]->cfg : cfg;
		struct hop *h = j->hop[i];

		err = open_hop(j, h, *t, o);
		*t = NULL;

		if (!err)
			err = lead_on(h, next, t);
	}

	return err;
}

bool jump_refused(const struct jump *j)
{
	return j && j->refused;
}

void jump_close(struct jump *j)
{
	/* The inner ones first: each goes through the next. */
	for (size_t i = 0; j && i < j->n; i++) {
		struct hop *h = j->hop[i];

		if (h->open) {
			loop_free(&h->l);
			conn_close(&h->c);
		}

		config_free(&h->cfg);
		hostspec_free(&h->name);
		free(h);
	}

	free(j);
}
