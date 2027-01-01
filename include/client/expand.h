/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_EXPAND_H
#define MACSSH_CLIENT_EXPAND_H

#include <limits.h>
#include <stdbool.h>

#include "client/config.h"
#include "crypto/crypto.h"

/* What a configuration's values may hold: tokens, variables and a ~. */

/*
 * The tokens HostName takes, those of ProxyCommand, those of User, and
 * those of the rest, as in OpenSSH 10.7p2.
 */
#define TOKENS_HOST	"h"
#define TOKENS_PROXY	"hknpr"
#define TOKENS_USER	"dhijkLlnpu"
#define TOKENS_ALL	TOKENS_USER "Cr"
/* As in ${HOME}. */
#define VARIABLE_START	"${"
/* What the name of a variable is made of in $NAME, which ends it. */
#define VARIABLE_CHARS	"ABCDEFGHIJKLMNOPQRSTUVWXYZ" \
			"abcdefghijklmnopqrstuvwxyz0123456789_"
/* A byte in hex. */
#define HEX_DIGITS	2
/* A user's number as text. */
#define UID_SIZE	sizeof("18446744073709551615")

/*
 * What the % tokens stand for, by their character; %C is worked out when
 * it is first needed, as it takes the others.
 */
struct tokens {
	const char *value[UCHAR_MAX + 1];
	char port[CONFIG_PORT_SIZE], uid[UID_SIZE];
	char host[HOST_NAME_MAX + 1], short_host[HOST_NAME_MAX + 1];
	char hash[HEX_DIGITS * CRYPTO_SHA1_LEN + 1];
	char *host_name;	/* from tokens_now() */
	bool unset;		/* expand() has met a variable not set */
};

/* The local tokens, and those known from the command line. */
int tokens_init(struct tokens *t, const struct config *c);

/*
 * All of them as they stand while @c is read, for Include: by HostName,
 * Port and User if they are set yet, else by their defaults. Free them
 * with tokens_free(), also after an error.
 */
int tokens_now(struct tokens *t, struct config *c);
void tokens_free(struct tokens *t);

/*
 * Replace *@s by its expansion, or fail naming @what: the @allowed
 * tokens, and with @env also ${VARIABLE}s.
 */
int expand(struct config *c, const char *what, char **s, struct tokens *t,
	   const char *allowed, bool env);

/*
 * Whether @s, a host or user name from the command line, may go into a
 * command that a shell runs: none of the shell's special characters, no
 * blank, control or leading '-' (OpenSSH's ssh_valid_hostname() and
 * ssh_valid_ruser(), CVE-2023-51385), and none of those in @also.
 */
bool expand_shell_safe(const char *s, const char *also);

/* A leading ~/ becomes @home; ~user is not taken. */
int expand_home(struct config *c, char **path, const char *home);

/* The name of a file: a leading ~/, and all tokens in the rest. */
int expand_path(struct config *c, const char *what, char **path,
		struct tokens *t);

#endif
