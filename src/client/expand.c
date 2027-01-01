// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "client/expand.h"

#define ASCII_DEL	0x7f

int tokens_init(struct tokens *t, const struct config *c)
{
	memset(t, 0, sizeof(*t));

	if (gethostname(t->host, sizeof(t->host)))
		return -errno;

	memcpy(t->short_host, t->host, strcspn(t->host, "."));
	snprintf(t->uid, sizeof(t->uid), "%lu", (unsigned long)getuid());

	t->value['d'] = c->home;
	t->value['i'] = t->uid;
	t->value['L'] = t->short_host;
	t->value['l'] = t->host;
	t->value['n'] = c->host;
	t->value['u'] = c->login;

	/* Until there are HostKeyAlias and ProxyJump. */
	t->value['k'] = c->host;
	t->value['j'] = "";

	/* HostName's own %h. */
	t->value['h'] = c->host;

	return 0;
}

int tokens_now(struct tokens *t, struct config *c)
{
	uint16_t port = c->port ? c->port : CONFIG_DEFAULT_PORT;
	int err = tokens_init(t, c);

	if (err)
		return err;

	if (c->host_name) {
		t->host_name = strdup(c->host_name);
		if (!t->host_name)
			return -ENOMEM;

		err = expand(c, "HostName", &t->host_name, t, TOKENS_HOST,
			     false);
		if (err)
			return err;

		t->value['h'] = t->host_name;
	}

	snprintf(t->port, sizeof(t->port), "%hu", port);
	t->value['p'] = t->port;
	t->value['r'] = c->user ? c->user : c->login;

	/* As OpenSSH: not the host as given, which it is in the end. */
	t->value['k'] = t->value['h'];

	return 0;
}

void tokens_free(struct tokens *t)
{
	free(t->host_name);
	t->host_name = NULL;
}

/*
 * %C, a name for the connection: that of OpenSSH 10.7p2, for both alike. The
 * NUL after each part keeps port 222 of 10.0.0.12 and port 2222 of 10.0.0.1
 * apart, which 10.6p2 and older give one name.
 */
static int hash_token(struct tokens *t)
{
	uint8_t hash[CRYPTO_SHA1_LEN];
	int len, err;
	char *s;

	len = asprintf(&s, "%s%c%s%c%s%c%s%c%s%c", t->value['l'], '\0',
		       t->value['h'], '\0', t->value['p'], '\0',
		       t->value['r'], '\0', t->value['j'], '\0');
	if (len < 0)
		return -ENOMEM;

	err = crypto_sha1(s, len, hash);
	free(s);

	if (err)
		return err;

	for (size_t i = 0; i < sizeof(hash); i++)
		snprintf(t->hash + HEX_DIGITS * i, HEX_DIGITS + 1, "%02x",
			 hash[i]);

	t->value['C'] = t->hash;

	return 0;
}

/* Write what the token %@k of @what stands for, if it is @allowed one. */
static int put_token(struct config *c, const char *what, FILE *f,
		     struct tokens *t, const char *allowed, char k)
{
	const char *value = NULL;
	int err;

	if (k == '%') {
		fputc(k, f);
		return 0;
	}

	if (strchr(allowed, k)) {
		if (k == 'C' && !t->value['C']) {
			err = hash_token(t);
			if (err)
				return err;
		}

		value = t->value[(unsigned char)k];
	}

	if (!value)
		return config_error(c, "%s: unknown token %%%.1s", what, &k);

	fputs(value, f);

	return 0;
}

/*
 * Write the value of the ${VARIABLE} at *@s, and move *@s to its }. One
 * that is not set is an error, as with OpenSSH: a file or a user's name
 * with a part missing is none that was meant.
 */
static int put_variable(struct config *c, const char *what, FILE *f,
			struct tokens *t, const char **s)
{
	const char *name = *s + strlen(VARIABLE_START), *value;
	size_t n = strcspn(name, "}");
	int err = 0;
	char *copy;

	if (!n || !name[n])
		return config_error(c, "%s: %s is not ${VARIABLE}", what, *s);

	copy = strndup(name, n);
	if (!copy)
		return -ENOMEM;

	value = getenv(copy);
	if (value)
		fputs(value, f);
	else
		err = config_error(c, "%s: the variable %s is not set", what,
				   copy);

	t->unset = !value;
	free(copy);
	*s = name + n;

	return err;
}

int expand(struct config *c, const char *what, char **s, struct tokens *t,
	   const char *allowed, bool env)
{
	char *out = NULL;
	int err = 0;
	size_t len;
	FILE *f;

	f = open_memstream(&out, &len);
	if (!f)
		return -ENOMEM;

	for (const char *p = *s; !err && *p; p++) {
		if (*p == '%')
			err = put_token(c, what, f, t, allowed, *++p);
		else if (env && !strncmp(p, VARIABLE_START,
					 strlen(VARIABLE_START)))
			err = put_variable(c, what, f, t, &p);
		else
			fputc(*p, f);
	}

	if (ferror(f) && !err)
		err = -ENOMEM;

	if (fclose(f) && !err)
		err = -ENOMEM;

	if (err) {
		free(out);
		return err;
	}

	free(*s);
	*s = out;

	return 0;
}

bool expand_shell_safe(const char *s, const char *also)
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

int expand_home(struct config *c, char **path, const char *home)
{
	char *p = *path, *out;

	if (p[0] != '~')
		return 0;

	if (p[1] && p[1] != '/')
		return config_error(c, "%s: ~user is not taken", p);

	if (asprintf(&out, "%s%s", home, p + 1) < 0)
		return -ENOMEM;

	free(p);
	*path = out;

	return 0;
}

int expand_path(struct config *c, const char *what, char **path,
		struct tokens *t)
{
	/* By its token, as the directory's own name is not to be expanded. */
	int err = expand_home(c, path, "%d");

	return err ? err : expand(c, what, path, t, TOKENS_ALL, true);
}
