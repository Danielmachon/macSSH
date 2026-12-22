/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_CANONICAL_H
#define MACSSH_CLIENT_CANONICAL_H

#include <stdbool.h>

#include "client/config.h"

/*
 * Whether @name is a domain's: letters, digits, _, - and single dots,
 * not beginning with a dot or a -, as OpenSSH's valid_domain().
 */
bool canonical_valid_domain(const char *name);

/*
 * Make *@host the host's full name in the DNS, as CanonicalizeHostname
 * and the keywords with it say in @c. It stays as it is if they do not
 * ask for that or none is found. -EINVAL, said by config_error(), if
 * CanonicalizeFallbackLocal does not let it.
 */
int canonical_name(struct config *c, char **host);

#endif
