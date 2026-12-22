// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "client/hostkey.h"
#include "client/hostkeys.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

/* The prove request: its name, want_reply, and a blob for each key. */
#define PROVE_MAX	(1 + BUF_U32_LEN + sizeof(HOSTKEYS_PROVE) + 1 + \
			 KH_UPDATE_KEYS_MAX * (BUF_U32_LEN + HOSTKEY_BLOB_LEN))
/* What a key's proof signs: two strings and the key's blob. */
#define SIGNED_MAX	(BUF_U32_LEN + sizeof(HOSTKEYS_PROVE) + BUF_U32_LEN + \
			 KEX_HASH_LEN + BUF_U32_LEN + HOSTKEY_BLOB_LEN)

int hostkeys_signed_data(struct buf *b, const uint8_t *session_id,
			 size_t id_len, const uint8_t pub[CRYPTO_SIG_PUB_LEN])
{
	int err = buf_put_cstring(b, HOSTKEYS_PROVE);

	if (!err)
		err = buf_put_string(b, session_id, id_len);

	if (!err)
		err = kex_put_blob(b, pub, CRYPTO_SIG_PUB_LEN);

	return err;
}

/* Whether the user's own files may be changed for this connection. */
static bool may_update(const struct conn *c)
{
	const struct config_files *f = &c->cfg->user_known_hosts;

	if (!c->cfg->update_host_keys || !f->n)
		return false;

	if (c->key == CONN_KEY_ADDED)
		return true;

	if (c->key != CONN_KEY_KNOWN)
		return false;

	/* Not from GlobalKnownHostsFile, which is not the user's. */
	for (size_t i = 0; i < f->n; i++) {
		if (c->kh.at.file == f->path[i])
			return true;
	}

	return false;
}

/*
 * The server's keys: its ML-DSA ones into @h. -EBADMSG for a list that
 * is malformed or names a key twice, -E2BIG for one too long.
 */
static int read_keys(struct hostkeys *h, struct rd *r)
{
	const uint8_t *blobs[HOSTKEYS_LISTED_MAX], *type, *pub;
	size_t lens[HOSTKEYS_LISTED_MAX], n = 0, type_len;

	while (rd_left(r)) {
		struct rd b;

		if (n == ARRAY_SIZE(blobs))
			return -E2BIG;

		if (rd_string(r, &blobs[n], &lens[n]))
			return -EBADMSG;

		for (size_t i = 0; i < n; i++) {
			if (lens[i] == lens[n] &&
			    !memcmp(blobs[i], blobs[n], lens[n]))
				return -EBADMSG;
		}

		rd_init(&b, blobs[n], lens[n]);
		if (rd_string(&b, &type, &type_len))
			return -EBADMSG;

		if (type_len != strlen(KEX_HOST_KEY_ALG) ||
		    memcmp(type, KEX_HOST_KEY_ALG, type_len)) {
			n++;
			continue;
		}

		if (kex_parse_blob(blobs[n], lens[n], CRYPTO_SIG_PUB_LEN, &pub))
			return -EBADMSG;

		if (h->n == ARRAY_SIZE(h->keys))
			return -E2BIG;

		memcpy(h->keys[h->n++], pub, CRYPTO_SIG_PUB_LEN);
		n++;
	}

	return 0;
}

/* Whether @h lists @pub. */
static bool lists(const struct hostkeys *h, const uint8_t *pub)
{
	for (size_t i = 0; i < h->n; i++) {
		if (!memcmp(h->keys[i], pub, CRYPTO_SIG_PUB_LEN))
			return true;
	}

	return false;
}

/* Rewrite the user's files: the first with the keys, the rest without. */
static void rewrite(const struct hostkeys *h, const struct conn *c)
{
	const struct config_files *f = &c->cfg->user_known_hosts;
	bool changed;

	for (size_t i = 0; i < f->n; i++) {
		int err = kh_replace(f->path[i], c->name, h->keys[0], h->n,
				     !i, c->cfg->hash_known_hosts, &changed);

		if (err)
			log_warn("%s: cannot update the host keys of %s: %s",
				 f->path[i], c->name, strerror(-err));
	}
}

static int proved(void *arg, bool ok, const uint8_t *msg, size_t len)
{
	struct hostkeys *h = arg;

	return hostkeys_proved(h, h->c, msg, len);
}

/* Ask the server to prove it has the keys @h marks. */
static int ask(struct hostkeys *h, struct conn *c)
{
	struct buf b;
	int err;

	buf_init(&b, PROVE_MAX);
	err = buf_put_u8(&b, SSH_MSG_GLOBAL_REQUEST);
	if (!err)
		err = buf_put_cstring(&b, HOSTKEYS_PROVE);

	if (!err)
		err = buf_put_bool(&b, true);

	for (size_t i = 0; i < h->n && !err; i++) {
		if (h->asked[i])
			err = kex_put_blob(&b, h->keys[i], CRYPTO_SIG_PUB_LEN);
	}

	if (!err)
		err = conn_global_request(c, b.data, b.len, proved, h);

	buf_free(&b);

	return err;
}

int hostkeys_offered(struct hostkeys *h, struct conn *c, struct rd *r)
{
	const char *const *files =
		(const char *const *)c->cfg->user_known_hosts.path;
	struct kh_scan s;
	size_t n_new = 0;
	int err;

	if (h->seen)
		return -EPROTO;

	h->seen = true;
	h->c = c;

	if (!may_update(c))
		return 0;

	err = read_keys(h, r);
	if (err) {
		log_debug("%s: its list of host keys is not used: %s", c->name,
			  strerror(-err));
		h->n = 0;
		return 0;
	}

	/*
	 * No ML-DSA key, or not the one that just signed: as OpenSSH, a
	 * list that would leave the host unknown changes nothing.
	 */
	if (!lists(h, c->host_pub)) {
		log_debug("%s: its list of host keys lacks the one it used: "
			  "not updated", c->name);
		h->n = 0;
		return 0;
	}

	err = kh_scan(files, c->cfg->user_known_hosts.n, c->name, h->keys[0],
		      h->n, &s);
	if (err) {
		log_warn("cannot update the host keys of %s: %s", c->name,
			 strerror(-err));
		return 0;
	}

	if (s.complex) {
		log_debug("%s: known_hosts lists it by a pattern, with other "
			  "names or its keys under others: not updated",
			  c->name);
		return 0;
	}

	for (size_t i = 0; i < h->n; i++) {
		h->asked[i] = !s.listed[i];
		n_new += h->asked[i];
	}

	/* Only keys to remove: that needs no proof, as with OpenSSH. */
	if (!n_new) {
		if (s.n_old)
			rewrite(h, c);

		return 0;
	}

	return ask(h, c);
}

/* Check the proof for key @i, read by @r. */
static int check_proof(const struct hostkeys *h, const struct conn *c,
		       size_t i, struct rd *r)
{
	const uint8_t *blob, *sig;
	uint8_t data[SIGNED_MAX];
	struct buf b;
	size_t len;
	int err;

	if (rd_string(r, &blob, &len) ||
	    kex_parse_blob(blob, len, CRYPTO_SIG_LEN, &sig))
		return -EBADMSG;

	buf_init(&b, sizeof(data));
	err = hostkeys_signed_data(&b, c->k.session_id,
				   sizeof(c->k.session_id), h->keys[i]);
	if (!err)
		err = crypto_sig_verify(h->keys[i], CRYPTO_SIG_PUB_LEN, b.data,
					b.len, sig, CRYPTO_SIG_LEN);

	buf_free(&b);

	return err;
}

/* The list, as a global request, which is taken whatever comes of it. */
static int listed(struct loop *l, void *arg, struct rd *r)
{
	int err = hostkeys_offered(arg, l->c, r);

	return err ? err : 1;
}

int hostkeys_watch(struct hostkeys *h, struct loop *l)
{
	return loop_on_request(l, HOSTKEYS_ADVERT, listed, h);
}

int hostkeys_proved(struct hostkeys *h, struct conn *c, const uint8_t *pl,
		    size_t len)
{
	uint8_t type;
	struct rd r;
	int err = 0;

	rd_init(&r, pl, len);
	if (rd_u8(&r, &type) || type != SSH_MSG_REQUEST_SUCCESS) {
		log_warn("%s did not prove it has its new host keys: none "
			 "is added", c->name);
		return 0;
	}

	for (size_t i = 0; i < h->n && !err; i++) {
		if (h->asked[i])
			err = check_proof(h, c, i, &r);
	}

	if (!err)
		err = rd_end(&r);

	if (err) {
		log_warn("%s gave a bad proof for its new host keys: none is "
			 "added", c->name);
		return 0;
	}

	rewrite(h, c);

	return 0;
}
