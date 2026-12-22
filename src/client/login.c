// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "client/agent.h"
#include "client/explain.h"
#include "client/hostkey.h"
#include "client/keyfile.h"
#include "client/login.h"
#include "core/ssh.h"
#include "core/userauth.h"
#include "util/log.h"
#include "util/mem.h"

#define FROM_AGENT	"the agent"
#define KEYS_MAX	(LOGIN_AGENT_KEYS_MAX + CONFIG_LIST_MAX)

/* A key to try: the agent's, or a file's with its private key. */
struct key {
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	const char *from;
	struct crypto_sig_key *priv;
};

struct login {
	struct conn *c;
	struct agent agent;
	struct key keys[KEYS_MAX];
	size_t n;
};

static int sign_request(void *arg, const uint8_t *pub, const uint8_t *data,
			size_t len, uint8_t sig[CRYPTO_SIG_LEN])
{
	struct login *l = arg;

	for (size_t i = 0; i < l->n; i++) {
		const struct key *k = &l->keys[i];
		char fp[HOSTKEY_FP_SIZE];
		int err;

		if (memcmp(k->pub, pub, sizeof(k->pub)))
			continue;

		if (k->priv)
			err = crypto_sig_sign(k->priv, data, len, sig,
					      CRYPTO_SIG_LEN);
		else
			err = agent_sign(&l->agent, pub, data, len, sig);

		/* The next key is tried. */
		if (err && !hostkey_fingerprint(pub, fp))
			log_warn("%s did not sign with %s: %s", k->from, fp,
				 err == -EPERM ? "refused" : strerror(-err));

		return err;
	}

	return -ENOKEY;
}

static bool have(const struct login *l, const uint8_t *pub)
{
	for (size_t i = 0; i < l->n; i++) {
		if (!memcmp(l->keys[i].pub, pub, CRYPTO_SIG_PUB_LEN))
			return true;
	}

	return false;
}

static const char *agent_path(const struct config *cfg)
{
	if (!cfg->identity_agent)
		return NULL;

	if (!strcmp(cfg->identity_agent, CONFIG_AGENT_FROM_ENV))
		return getenv(CONFIG_AGENT_FROM_ENV);

	return cfg->identity_agent;
}

/* The agent's keys, if there is an agent. */
static void add_agent_keys(struct login *l)
{
	struct agent_key keys[LOGIN_AGENT_KEYS_MAX];
	const char *path = agent_path(l->c->cfg);
	size_t n;
	int err;

	if (!path || !*path)
		return;

	err = agent_open(&l->agent, path);
	if (err) {
		log_debug("no agent at %s: %s", path, strerror(-err));
		return;
	}

	err = agent_keys(&l->agent, keys, ARRAY_SIZE(keys), &n);
	if (err) {
		log_warn("the agent at %s: %s", path, strerror(-err));
		agent_close(&l->agent);
		return;
	}

	for (size_t i = 0; i < n; i++) {
		memcpy(l->keys[l->n].pub, keys[i].pub, CRYPTO_SIG_PUB_LEN);
		l->keys[l->n++].from = FROM_AGENT;
	}
}

/* Say why the key file @path is not used. */
static void say_file(const char *path, int err)
{
	switch (err) {
	case -ENOENT:
		log_debug("%s: no such file", path);
		break;
	case -EKEYREJECTED:
		log_warn("%s has a passphrase: add it to ssh-agent with "
			 "ssh-add", path);
		break;
	case -EPERM:
		log_err("%s may be read by others, so it is not used; "
			"chmod 600 %s", path, path);
		break;
	case -ENOKEY:
		log_debug("%s: not an %s key", path, KEX_HOST_KEY_ALG);
		break;
	default:
		log_warn("%s: %s", path, strerror(-err));
		break;
	}
}

/* The identity files' keys that the agent does not hold already. */
static void add_file_keys(struct login *l)
{
	const struct config_list *ids = &l->c->cfg->identities;

	for (size_t i = 0; i < ids->n && l->n < KEYS_MAX; i++) {
		struct key *k = &l->keys[l->n];
		struct keyfile kf;
		int err;

		err = keyfile_read(ids->item[i], &kf);
		if (err) {
			say_file(ids->item[i], err);
			continue;
		}

		if (!have(l, kf.pub))
			err = crypto_sig_key_new(&k->priv, kf.priv,
						 sizeof(kf.priv));
		else
			err = -EEXIST;

		memcpy(k->pub, kf.pub, sizeof(k->pub));
		keyfile_wipe(&kf);

		if (err == -EEXIST)
			continue;

		if (err) {
			say_file(ids->item[i], err);
			continue;
		}

		k->from = ids->item[i];
		l->n++;
	}
}

static void free_keys(struct login *l)
{
	for (size_t i = 0; i < l->n; i++)
		crypto_sig_key_free(l->keys[i].priv);

	agent_close(&l->agent);
}

/*
 * A banner, line by line, so that its lines stay lines; a CR before a
 * line's end is part of it (RFC 4252 section 5.4 asks for CRLF).
 */
static void say_banner(const char *text)
{
	while (*text) {
		size_t n = strcspn(text, "\n"), len = n;

		if (len && text[len - 1] == '\r')
			len--;

		log_info("%.*s", (int)len, text);
		text += n + !!text[n];
	}
}

static int say_refused(const struct login *l, const struct userauth *ua,
		       int err)
{
	const char *name = l->c->name;

	if (err == -ENOTSUP)
		log_err("%s does not take %s user keys: its server-sig-algs "
			"does not list them", name, KEX_HOST_KEY_ALG);

	if (err != -EACCES)
		return err;

	if (ua->partial)
		log_err("%s: the key was taken, but more is wanted: %s",
			name, ua->methods);
	else if (!strstr(ua->methods, "publickey"))
		log_err("%s takes no public keys, only: %s", name,
			ua->methods);
	else
		log_err("%s: permission denied for %s, with %zu key%s tried",
			name, ua->user, l->n, l->n == 1 ? "" : "s");

	return err;
}

/* Take messages until logged in. */
static int run_login(struct login *l, struct userauth *ua)
{
	int ret = userauth_start(ua);
	char fp[HOSTKEY_FP_SIZE];
	size_t len, next = 0;
	const uint8_t *pl;

	while (ret >= 0) {
		ret = conn_take(l->c, &pl, &len);
		if (ret == -EAGAIN) {
			ret = conn_wait(l->c, NULL, 0, -1);
			continue;
		}

		if (ret)
			break;

		ret = userauth_recv(ua, pl, len);
		switch (ret) {
		case USERAUTH_DONE:
			return 0;
		case USERAUTH_BANNER_SHOWN:
			say_banner(ua->banner);
			break;
		case USERAUTH_NEXT_KEY:
			if (next == l->n)
				return say_refused(l, ua, -EACCES);

			if (!hostkey_fingerprint(l->keys[next].pub, fp))
				log_debug("trying the key %s from %s", fp,
					  l->keys[next].from);

			ret = userauth_try(ua, l->keys[next++].pub);
			break;
		case USERAUTH_PASS:
			/* OpenSSH sends EXT_INFO again before success. */
			if (pl[0] == SSH_MSG_EXT_INFO)
				ret = kex_ext_info(&l->c->k, pl, len);
			else
				ret = -EPROTO;
			break;
		}
	}

	return say_refused(l, ua, ret);
}

int login_run(struct conn *c)
{
	struct login l = { .c = c, .agent = { .fd = -1 } };
	struct userauth ua;
	int err;

	add_agent_keys(&l);
	add_file_keys(&l);
	if (!l.n) {
		log_err("no %s key to log in with: make one with ssh-keygen "
			"-t mldsa44-ed25519, or add one to ssh-agent",
			KEX_HOST_KEY_ALG);
		free_keys(&l);
		return -ENOKEY;
	}

	err = userauth_setup(&ua, &c->p, &c->k, c->cfg->user, sign_request,
			     &l);
	if (err)
		log_err("%s: not a user name macSSH can send", c->cfg->user);

	if (!err)
		err = run_login(&l, &ua);

	free_keys(&l);

	return err;
}

int login_explained(struct conn *c)
{
	int err = login_run(c);

	/* Refusals are said as they come. */
	if (err && err != -EACCES && err != -ENOKEY && err != -ENOTSUP &&
	    err != -EINVAL)
		conn_explain(c, err);

	return err;
}
