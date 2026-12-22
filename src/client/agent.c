// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "client/agent.h"
#include "client/hostkey.h"
#include "core/kex.h"
#include "util/buf.h"

/* Messages, draft-miller-ssh-agent section 6.1. */
#define AGENT_FAILURE			5
#define AGENTC_REQUEST_IDENTITIES	11
#define AGENT_IDENTITIES_ANSWER		12
#define AGENTC_SIGN_REQUEST		13
#define AGENT_SIGN_RESPONSE		14
/* Older forms of failure, which OpenSSH takes too. */
#define AGENT2_FAILURE			30
#define COM_AGENT2_FAILURE		102
/* A request: its type, a key blob, the data and the flags. */
#define AGENT_REQUEST_ROOM		(1 + 3 * BUF_U32_LEN + HOSTKEY_BLOB_LEN)

int agent_open(struct agent *a, const char *path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	size_t n = strlen(path);
	int err, fd;

	a->fd = -1;

	if (n >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;

	memcpy(addr.sun_path, path, n + 1);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr))) {
		err = -errno;
		close(fd);
		return err;
	}

	a->fd = fd;

	return 0;
}

void agent_close(struct agent *a)
{
	if (a->fd >= 0)
		close(a->fd);

	a->fd = -1;
}

static int send_all(int fd, const uint8_t *p, size_t n)
{
	while (n) {
		ssize_t done = send(fd, p, n, MSG_NOSIGNAL);

		if (done < 0 && errno == EINTR)
			continue;

		if (done < 0)
			return -errno;

		p += done;
		n -= done;
	}

	return 0;
}

static int recv_all(int fd, uint8_t *p, size_t n)
{
	while (n) {
		ssize_t got = recv(fd, p, n, 0);

		if (got < 0 && errno == EINTR)
			continue;

		if (got < 0)
			return -errno;

		if (!got)
			return -ECONNRESET;

		p += got;
		n -= got;
	}

	return 0;
}

/* Send @req, a message without its length, and read the answer. */
static int call(struct agent *a, const struct buf *req, struct buf *reply)
{
	uint8_t len[BUF_U32_LEN], *p = NULL;
	uint32_t n = 0;
	int err;

	if (a->fd < 0)
		return -ENOTCONN;

	buf_store_u32(len, req->len);
	err = send_all(a->fd, len, sizeof(len));
	if (!err)
		err = send_all(a->fd, req->data, req->len);

	if (!err)
		err = recv_all(a->fd, len, sizeof(len));

	if (!err) {
		n = buf_load_u32(len);
		err = n > AGENT_REPLY_MAX ? -EBADMSG :
					    buf_reserve(reply, n, &p);
	}

	if (!err)
		err = recv_all(a->fd, p, n);

	/* What is left unread would be taken as the next reply. */
	if (err)
		agent_close(a);

	return err;
}

static bool failed(uint8_t type)
{
	return type == AGENT_FAILURE || type == AGENT2_FAILURE ||
	       type == COM_AGENT2_FAILURE;
}

/* The answer's type: 0, -EPERM for a failure, else -EBADMSG. */
static int answer_type(struct rd *r, uint8_t want)
{
	uint8_t type;

	if (rd_u8(r, &type))
		return -EBADMSG;

	if (failed(type))
		return -EPERM;

	return type == want ? 0 : -EBADMSG;
}

/* Keep the key in @blob if it is one of ours and there is room. */
static int take_key(const uint8_t *blob, size_t len, const uint8_t *comment,
		    size_t comment_len, struct agent_key *keys, size_t max,
		    size_t *n)
{
	const uint8_t *type, *pub;
	size_t type_len;
	struct rd r;

	rd_init(&r, blob, len);
	if (rd_string(&r, &type, &type_len))
		return -EBADMSG;

	if (type_len != strlen(KEX_HOST_KEY_ALG) ||
	    memcmp(type, KEX_HOST_KEY_ALG, type_len) || *n == max)
		return 0;

	if (kex_parse_blob(blob, len, CRYPTO_SIG_PUB_LEN, &pub))
		return -EBADMSG;

	memcpy(keys[*n].pub, pub, CRYPTO_SIG_PUB_LEN);

	if (comment_len > AGENT_COMMENT_MAX)
		comment_len = AGENT_COMMENT_MAX;

	memcpy(keys[*n].comment, comment, comment_len);
	keys[*n].comment[comment_len] = '\0';
	(*n)++;

	return 0;
}

int agent_keys(struct agent *a, struct agent_key *keys, size_t max,
	       size_t *n)
{
	const uint8_t *blob, *comment;
	size_t blob_len, comment_len;
	struct buf req, reply;
	uint32_t count;
	struct rd r;
	int err;

	*n = 0;
	buf_init(&req, 1);
	buf_init(&reply, AGENT_REPLY_MAX);
	err = buf_put_u8(&req, AGENTC_REQUEST_IDENTITIES);
	if (!err)
		err = call(a, &req, &reply);

	if (err)
		goto out;

	rd_init(&r, reply.data, reply.len);
	err = answer_type(&r, AGENT_IDENTITIES_ANSWER);
	if (!err && (rd_u32(&r, &count) || count > AGENT_KEYS_MAX))
		err = -EBADMSG;

	for (uint32_t i = 0; !err && i < count; i++) {
		if (rd_string(&r, &blob, &blob_len) ||
		    rd_string(&r, &comment, &comment_len))
			err = -EBADMSG;
		else
			err = take_key(blob, blob_len, comment, comment_len,
				       keys, max, n);
	}

	if (!err && rd_end(&r))
		err = -EBADMSG;

	if (err)
		*n = 0;

out:
	buf_free(&req);
	buf_free(&reply);

	return err;
}

int agent_sign(struct agent *a, const uint8_t pub[CRYPTO_SIG_PUB_LEN],
	       const void *data, size_t len, uint8_t sig[CRYPTO_SIG_LEN])
{
	uint8_t blob[HOSTKEY_BLOB_LEN];
	const uint8_t *s, *body;
	struct buf req, reply;
	size_t s_len;
	struct rd r;
	int err;

	hostkey_blob(pub, blob);
	buf_init(&req, AGENT_REQUEST_ROOM + len);
	buf_init(&reply, AGENT_REPLY_MAX);
	err = buf_put_u8(&req, AGENTC_SIGN_REQUEST);
	if (!err)
		err = buf_put_string(&req, blob, sizeof(blob));

	if (!err)
		err = buf_put_string(&req, data, len);

	/* No flags: they choose among RSA signatures. */
	if (!err)
		err = buf_put_u32(&req, 0);

	if (!err)
		err = call(a, &req, &reply);

	if (err)
		goto out;

	rd_init(&r, reply.data, reply.len);
	err = answer_type(&r, AGENT_SIGN_RESPONSE);
	if (!err && (rd_string(&r, &s, &s_len) || rd_end(&r) ||
		     kex_parse_blob(s, s_len, CRYPTO_SIG_LEN, &body)))
		err = -EBADMSG;

	if (!err)
		memcpy(sig, body, CRYPTO_SIG_LEN);

out:
	buf_free(&req);
	buf_free(&reply);

	return err;
}
