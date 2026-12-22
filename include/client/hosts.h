/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_HOSTS_H
#define MACSSH_CLIENT_HOSTS_H

/*
 * The names of hosts that a shell can complete: those of the Host lines
 * and of the known_hosts files. As they end up in a command line, only
 * names of letters, digits, '.', '-' and '_' are kept: no patterns, no
 * hashed names, and nothing that a shell would take for more.
 */

#include <stddef.h>
#include <stdio.h>

#include "client/config.h"

struct hosts {
	char **name;
	size_t n, cap;
	int err;		/* the first from hosts_add() */
};

/* Keep @name, of a struct hosts at @arg, if it is one to keep. */
void hosts_add(void *arg, const char *name);

/* Add the names that @cfg's known_hosts files have, without ports. */
int hosts_add_known(struct hosts *h, const struct config *cfg);

/* Print them, sorted, each once and on a line of its own. */
int hosts_print(struct hosts *h, FILE *f);

void hosts_free(struct hosts *h);

#endif
