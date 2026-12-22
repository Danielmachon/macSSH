/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_MATCH_LINE_H
#define MACSSH_CLIENT_MATCH_LINE_H

#include <stdbool.h>

#include "client/config.h"

/*
 * Whether all criteria of a Match line, its @argc words @arg, hold for
 * what @c says so far: *@holds. With @dead they are only checked, and no
 * command is run. A mistake is -EINVAL, said by config_error().
 */
int match_line(struct config *c, char **arg, int argc, bool dead, bool *holds);

#endif
