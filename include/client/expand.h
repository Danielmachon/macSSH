/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_EXPAND_H
#define MACSSH_CLIENT_EXPAND_H

#include "client/config.h"

/* What a configuration's values may hold: tokens and a ~. */

/* What the % tokens of a string stand for. */
struct tokens {
	const char *h, *n, *p, *r;
	const char *allowed;
};

/* Replace *@s by its expansion, or fail naming @what. */
int expand(struct config *c, const char *what, char **s,
	   const struct tokens *t);

/* A leading ~/ becomes @home; ~user is not taken. */
int expand_home(struct config *c, char **path, const char *home);

#endif
