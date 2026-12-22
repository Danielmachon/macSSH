// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "core/ssh.h"
#include "core/userauth.h"
#include "util/buf.h"
#include "util/mem.h"

#define SERVICE_USERAUTH	"ssh-userauth"
#define SERVICE_CONNECTION	"ssh-connection"
#define METHOD_NONE		"none"
#define METHOD_PUBLICKEY	"publickey"
/* RFC 4252 section 6: the messages of user authentication. */
#define USERAUTH_MSG_FIRST	SSH_MSG_USERAUTH_REQUEST
#define USERAUTH_MSG_LAST	79

static int fail(struct userauth *ua, int err)
{
	ua->err = err;

	return err;
}

int userauth_setup(struct userauth *ua, struct packet *p,
		   const struct kex *k, const char *user,
		   userauth_sign_fn sign, void *arg)
{
	size_t n = strlen(user);

	memset(ua, 0, sizeof(*ua));

	if (!n || n > USERAUTH_USER_MAX)
		return -EINVAL;

	ua->p = p;
	ua->k = k;
	memcpy(ua->session_id, k->session_id, sizeof(ua->session_id));
	memcpy(ua->user, user, n + 1);
	ua->sign = sign;
	ua->sign_arg = arg;

	return 0;
}

static int send_buf(struct userauth *ua, struct buf *b, int err)
{
	if (!err)
		err = packet_send(ua->p, b->data, b->len);

	buf_free(b);

	return err ? fail(ua, err) : 0;
}

int userauth_start(struct userauth *ua)
{
	struct buf b;
	int err;

	if (ua->state != USERAUTH_IDLE)
		return -EINVAL;

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = buf_put_u8(&b, SSH_MSG_SERVICE_REQUEST);
	if (!err)
		err = buf_put_cstring(&b, SERVICE_USERAUTH);

	ua->state = USERAUTH_SERVICE;

	return send_buf(ua, &b, err);
}

/* A request's start: who, for what, and how. */
static int put_request(struct userauth *ua, struct buf *b, const char *method)
{
	int err = buf_put_u8(b, SSH_MSG_USERAUTH_REQUEST);

	if (!err)
		err = buf_put_cstring(b, ua->user);

	if (!err)
		err = buf_put_cstring(b, SERVICE_CONNECTION);

	if (!err)
		err = buf_put_cstring(b, method);

	return err;
}

/* A publickey request for our key, signed or not, without the signature. */
static int put_key_request(struct userauth *ua, struct buf *b, bool sign)
{
	int err = put_request(ua, b, METHOD_PUBLICKEY);

	if (!err)
		err = buf_put_bool(b, sign);

	if (!err)
		err = buf_put_cstring(b, KEX_HOST_KEY_ALG);

	if (!err)
		err = kex_put_blob(b, ua->pub, sizeof(ua->pub));

	return err;
}

static int service_accept(struct userauth *ua, struct rd *r)
{
	const uint8_t *name;
	struct buf b;
	size_t len;
	int err;

	if (ua->state != USERAUTH_SERVICE)
		return fail(ua, -EPROTO);

	if (rd_string(r, &name, &len) || rd_end(r) ||
	    len != strlen(SERVICE_USERAUTH) ||
	    memcmp(name, SERVICE_USERAUTH, len))
		return fail(ua, -EBADMSG);

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = put_request(ua, &b, METHOD_NONE);
	ua->state = USERAUTH_NONE;
	err = send_buf(ua, &b, err);

	return err ? err : USERAUTH_WAIT;
}

static int failure(struct userauth *ua, struct rd *r)
{
	const uint8_t *list;
	size_t len;

	if (ua->state != USERAUTH_NONE && ua->state != USERAUTH_QUERY &&
	    ua->state != USERAUTH_SIGNED)
		return fail(ua, -EPROTO);

	if (rd_name_list(r, &list, &len) || rd_bool(r, &ua->partial) ||
	    rd_end(r))
		return fail(ua, -EBADMSG);

	ua->state = USERAUTH_READY;

	if (len > USERAUTH_METHODS_MAX)
		len = USERAUTH_METHODS_MAX;

	memcpy(ua->methods, list, len);
	ua->methods[len] = '\0';

	if (!name_list_has(list, len, METHOD_PUBLICKEY))
		return fail(ua, -EACCES);

	return USERAUTH_NEXT_KEY;
}

static int success(struct userauth *ua, struct rd *r)
{
	if (ua->state != USERAUTH_NONE && ua->state != USERAUTH_SIGNED)
		return fail(ua, -EPROTO);

	if (rd_end(r))
		return fail(ua, -EBADMSG);

	ua->state = USERAUTH_OVER;

	return USERAUTH_DONE;
}

static int banner(struct userauth *ua, struct rd *r)
{
	const uint8_t *text, *lang;
	size_t len, lang_len;

	if (ua->state == USERAUTH_IDLE || ua->state == USERAUTH_OVER)
		return fail(ua, -EPROTO);

	if (rd_string(r, &text, &len) || rd_string(r, &lang, &lang_len) ||
	    rd_end(r))
		return fail(ua, -EBADMSG);

	if (len > USERAUTH_BANNER_MAX)
		len = USERAUTH_BANNER_MAX;

	memcpy(ua->banner, text, len);
	ua->banner[len] = '\0';

	return USERAUTH_BANNER_SHOWN;
}

/* The server would take the key: sign the request and send it. */
static int pk_ok(struct userauth *ua, struct rd *r)
{
	const uint8_t *alg, *key, *pub;
	uint8_t sig[CRYPTO_SIG_LEN];
	size_t alg_len, key_len;
	struct buf b, data;
	int err;

	if (ua->state != USERAUTH_QUERY)
		return fail(ua, -EPROTO);

	/* It must name the key we sent. */
	if (rd_string(r, &alg, &alg_len) || rd_string(r, &key, &key_len) ||
	    rd_end(r) || alg_len != strlen(KEX_HOST_KEY_ALG) ||
	    memcmp(alg, KEX_HOST_KEY_ALG, alg_len) ||
	    kex_parse_blob(key, key_len, CRYPTO_SIG_PUB_LEN, &pub) ||
	    memcmp(pub, ua->pub, CRYPTO_SIG_PUB_LEN))
		return fail(ua, -EBADMSG);

	/* RFC 4252 section 7: the session ID, then the request. */
	buf_init(&b, PACKET_PAYLOAD_MAX);
	buf_init(&data, PACKET_PAYLOAD_MAX);
	err = put_key_request(ua, &b, true);
	if (!err)
		err = buf_put_string(&data, ua->session_id,
				     sizeof(ua->session_id));

	if (!err)
		err = buf_put_bytes(&data, b.data, b.len);

	/* A key that will not sign, as an agent may refuse, is passed over. */
	if (!err && ua->sign(ua->sign_arg, ua->pub, data.data, data.len, sig)) {
		buf_free(&data);
		buf_free(&b);
		ua->state = USERAUTH_READY;
		return USERAUTH_NEXT_KEY;
	}

	buf_free(&data);

	if (!err)
		err = kex_put_blob(&b, sig, sizeof(sig));

	ua->state = USERAUTH_SIGNED;
	err = send_buf(ua, &b, err);

	return err ? err : USERAUTH_WAIT;
}

int userauth_try(struct userauth *ua, const uint8_t pub[CRYPTO_SIG_PUB_LEN])
{
	struct buf b;
	int err;

	if (ua->err)
		return ua->err;

	if (ua->state != USERAUTH_READY)
		return -EINVAL;

	/*
	 * RFC 8308 section 3.1: a server-sig-algs that lacks ours is a
	 * refusal; without one, the server is just tried.
	 */
	if (ua->k->ext_sig_algs && !ua->k->ext_sig_alg)
		return fail(ua, -ENOTSUP);

	memcpy(ua->pub, pub, sizeof(ua->pub));
	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = put_key_request(ua, &b, false);
	ua->state = USERAUTH_QUERY;

	return send_buf(ua, &b, err);
}

int userauth_recv(struct userauth *ua, const uint8_t *pl, size_t len)
{
	uint8_t type;
	struct rd r;

	if (ua->err)
		return ua->err;

	rd_init(&r, pl, len);
	if (rd_u8(&r, &type))
		return fail(ua, -EBADMSG);

	switch (type) {
	case SSH_MSG_SERVICE_ACCEPT:
		return service_accept(ua, &r);
	case SSH_MSG_USERAUTH_FAILURE:
		return failure(ua, &r);
	case SSH_MSG_USERAUTH_SUCCESS:
		return success(ua, &r);
	case SSH_MSG_USERAUTH_BANNER:
		return banner(ua, &r);
	case SSH_MSG_USERAUTH_PK_OK:
		return pk_ok(ua, &r);
	}

	if (type >= USERAUTH_MSG_FIRST && type <= USERAUTH_MSG_LAST)
		return fail(ua, -EPROTO);

	return USERAUTH_PASS;
}
