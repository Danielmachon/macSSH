// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Received key exchange messages. The first byte picks a mode:
 *
 *   0  a KEXINIT, parsed and chosen from by either side
 *   1  KEX_HYBRID_REPLY to a client waiting for it
 *   2  the same, as bytes written over a well-formed reply
 *   3  KEX_HYBRID_INIT to a server waiting for it, written over a
 *      well-formed one
 *   4  EXT_INFO right after the first NEWKEYS
 *   5  a run of messages to a client from the start, each a length
 *      byte and that many bytes
 *   6  a reply built from fields whose lengths and names are chosen
 *
 * Nothing may crash or leak, what a parse returns must lie in its
 * input, and errors must stay.
 */

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/kex.h"
#include "core/packet.h"
#include "core/ssh.h"
#include "core/version.h"
#include "crypto/crypto.h"
#include "util/buf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static struct crypto_sig_key *host_key;
static uint8_t server_kexinit[1024], client_kexinit[1024];
static size_t server_kexinit_len, client_kexinit_len;
static uint8_t reply[8192], init[2048];
static size_t reply_len, init_len;

static int accept_key(void *arg, const uint8_t *pub, size_t len)
{
	return 0;
}

static size_t put_kexinit(uint8_t *out, bool server)
{
	struct buf b;
	size_t len;

	buf_init(&b, 1024);
	assert(kex_put_kexinit(&b, true, server) == 0);
	len = b.len;
	memcpy(out, b.data, len);
	buf_free(&b);

	return len;
}

static void put_blob(struct buf *b, const uint8_t *data, size_t len)
{
	assert(buf_put_u32(b, 4 + strlen(KEX_HOST_KEY_ALG) + 4 + len) == 0);
	assert(buf_put_cstring(b, KEX_HOST_KEY_ALG) == 0);
	assert(buf_put_string(b, data, len) == 0);
}

/* Messages well formed but for their contents, to write over. */
static void setup(void)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN], priv[CRYPTO_SIG_PRIV_LEN];
	uint8_t s_reply[CRYPTO_KEM_REPLY_LEN] = { 1 };
	uint8_t sig[CRYPTO_SIG_LEN] = { 2 };
	uint8_t c_init[CRYPTO_KEM_INIT_LEN];
	struct crypto_kem *kem;
	struct buf b;

	assert(crypto_init() == 0);
	assert(crypto_sig_key_generate(&host_key, priv, sizeof(priv)) == 0);
	assert(crypto_sig_key_public(host_key, pub, sizeof(pub)) == 0);
	server_kexinit_len = put_kexinit(server_kexinit, true);
	client_kexinit_len = put_kexinit(client_kexinit, false);

	buf_init(&b, sizeof(reply));
	assert(buf_put_u8(&b, SSH_MSG_KEX_HYBRID_REPLY) == 0);
	put_blob(&b, pub, sizeof(pub));
	assert(buf_put_string(&b, s_reply, sizeof(s_reply)) == 0);
	put_blob(&b, sig, sizeof(sig));
	reply_len = b.len;
	memcpy(reply, b.data, b.len);
	buf_free(&b);

	assert(crypto_kem_client_new(&kem, c_init, sizeof(c_init)) == 0);
	crypto_kem_free(kem);
	buf_init(&b, sizeof(init));
	assert(buf_put_u8(&b, SSH_MSG_KEX_HYBRID_INIT) == 0);
	assert(buf_put_string(&b, c_init, sizeof(c_init)) == 0);
	init_len = b.len;
	memcpy(init, b.data, b.len);
	buf_free(&b);
}

struct side {
	struct version v;
	struct packet p;
	struct kex k;
};

static void side_init(struct side *s, bool server)
{
	version_init(&s->v);
	snprintf(s->v.peer, sizeof(s->v.peer), "SSH-2.0-fuzz");
	s->v.done = true;
	packet_init(&s->p);

	if (server)
		assert(kex_setup_server(&s->k, &s->p, &s->v, host_key) == 0);
	else
		kex_setup(&s->k, &s->p, &s->v, accept_key, NULL);
}

static void side_free(struct side *s)
{
	kex_free(&s->k);
	packet_free(&s->p);
}

/*
 * Give @k one message, from a copy of just its size so that reading
 * past it is caught; an error must stay.
 */
static int give(struct kex *k, const uint8_t *msg, size_t len)
{
	uint8_t *copy = malloc(len ? len : 1);
	int ret;

	assert(copy);
	memcpy(copy, msg, len);
	ret = kex_recv(k, copy, len);
	if (ret < 0) {
		assert(k->err == ret);
		assert(kex_recv(k, copy, len) == ret);
	}

	free(copy);

	return ret;
}

static void fuzz_kexinit(const uint8_t *in, size_t size)
{
	uint8_t *data = malloc(size ? size : 1);
	struct kex_algs algs;
	struct kex_init ki;

	assert(data);
	memcpy(data, in, size);

	if (kex_parse_kexinit(data, size, &ki)) {
		free(data);
		return;
	}

	assert(ki.cookie > data && ki.cookie + 16 <= data + size);

	for (int i = 0; i < KEX_LISTS; i++)
		assert(ki.list[i] >= data &&
		       ki.list[i] + ki.list_len[i] <= data + size);

	for (int first = 0; first < 2; first++) {
		if (kex_choose(&ki, first, &algs) == KEX_OK)
			assert(algs.cipher_c2s <= CRYPTO_CHACHA20_POLY1305 &&
			       algs.cipher_s2c <= CRYPTO_CHACHA20_POLY1305);

		if (kex_choose_server(&ki, first, &algs) == KEX_OK)
			assert(algs.cipher_c2s <= CRYPTO_CHACHA20_POLY1305 &&
			       algs.cipher_s2c <= CRYPTO_CHACHA20_POLY1305);
	}

	free(data);
}

/* @msg of @len bytes, or a copy of @base with @data written over it. */
static size_t over(uint8_t *out, size_t max, const uint8_t *base,
		   size_t base_len, const uint8_t *data, size_t size)
{
	size_t off, len = base_len;

	if (size < 2)
		return 0;

	off = ((size_t)data[0] << 8 | data[1]) % base_len;
	data += 2;
	size -= 2;
	memcpy(out, base, base_len);

	if (off + size > max)
		size = max - off;

	memcpy(out + off, data, size);

	if (off + size > len)
		len = off + size;

	return len;
}

static void fuzz_reply(const uint8_t *data, size_t size, bool template)
{
	static uint8_t msg[sizeof(reply) + 4096];
	struct side c;
	size_t len;

	len = size < sizeof(msg) ? size : sizeof(msg);

	if (template) {
		len = over(msg, sizeof(msg), reply, reply_len, data, size);
		if (!len)
			return;
	} else {
		memcpy(msg, data, len);
	}

	if (!len)
		return;

	msg[0] = SSH_MSG_KEX_HYBRID_REPLY;
	side_init(&c, false);
	assert(kex_start(&c.k) == 0);
	assert(give(&c.k, server_kexinit, server_kexinit_len) == 0);
	assert(c.k.state == KEX_HYBRID);

	/* Without the server's key behind it, it never verifies. */
	assert(give(&c.k, msg, len) < 0);
	assert(!c.k.kem && !c.p.send_kex_done);
	side_free(&c);
}

/* A length near @want: the next byte, as a signed offset, if any. */
static size_t near(const uint8_t **data, size_t *size, size_t want)
{
	int8_t d;

	if (!*size)
		return want;

	d = (int8_t)**data;
	(*data)++;
	(*size)--;

	return d < -4 || d > 4 ? want : want + d;
}

static void fuzz_fields(const uint8_t *data, size_t size)
{
	static uint8_t fill[CRYPTO_SIG_LEN + 8];
	size_t pub_len, s_reply_len, sig_len;
	static const char *const names[] = {
		KEX_HOST_KEY_ALG, "ssh-ed25519", "", "ssh-mldsa44-ed2551",
	};
	unsigned int sel;
	struct side c;
	struct buf b;

	if (size < 1)
		return;

	sel = data[0];
	data++;
	size--;
	pub_len = near(&data, &size, CRYPTO_SIG_PUB_LEN);
	s_reply_len = near(&data, &size, CRYPTO_KEM_REPLY_LEN);
	sig_len = near(&data, &size, CRYPTO_SIG_LEN);
	memset(fill, 0x5a, sizeof(fill));
	memcpy(fill, data, size < sizeof(fill) ? size : sizeof(fill));

	buf_init(&b, 16384);
	assert(buf_put_u8(&b, SSH_MSG_KEX_HYBRID_REPLY) == 0);
	assert(buf_put_u32(&b, 4 + strlen(names[sel & 3]) + 4 + pub_len) == 0);
	assert(buf_put_cstring(&b, names[sel & 3]) == 0);
	assert(buf_put_string(&b, fill, pub_len) == 0);
	assert(buf_put_string(&b, fill, s_reply_len) == 0);
	assert(buf_put_u32(&b, 4 + strlen(names[sel >> 2 & 3]) + 4 +
			   sig_len) == 0);
	assert(buf_put_cstring(&b, names[sel >> 2 & 3]) == 0);
	assert(buf_put_string(&b, fill, sig_len) == 0);

	if (sel & 16)
		assert(buf_put_u8(&b, 0) == 0);

	side_init(&c, false);
	assert(kex_start(&c.k) == 0);
	assert(give(&c.k, server_kexinit, server_kexinit_len) == 0);
	assert(give(&c.k, b.data, b.len) < 0);
	side_free(&c);
	buf_free(&b);
}

static void fuzz_init(const uint8_t *data, size_t size)
{
	static uint8_t msg[sizeof(init) + 4096];
	struct side s;
	size_t len;
	int ret;

	len = over(msg, sizeof(msg), init, init_len, data, size);
	if (!len)
		return;

	msg[0] = SSH_MSG_KEX_HYBRID_INIT;
	side_init(&s, true);
	assert(kex_start(&s.k) == 0);
	assert(give(&s.k, client_kexinit, client_kexinit_len) == 0);
	ret = give(&s.k, msg, len);
	assert(ret <= 0);

	if (!ret)
		assert(s.k.state == KEX_NEWKEYS && s.p.send_kex_done);

	side_free(&s);
}

static void fuzz_ext_info(const uint8_t *data, size_t size)
{
	static uint8_t msg[65536];
	struct side c;
	size_t len;
	int ret;

	len = size + 1 < sizeof(msg) ? size + 1 : sizeof(msg);

	msg[0] = SSH_MSG_EXT_INFO;
	memcpy(msg + 1, data, len - 1);
	side_init(&c, false);
	c.k.done = 1;
	c.k.ext_info_next = true;
	ret = give(&c.k, msg, len);
	assert(ret == 0 || ret == -EBADMSG);
	assert(!ret == c.k.ext_info);
	side_free(&c);
}

static void fuzz_run(const uint8_t *data, size_t size)
{
	struct side c;
	int ret = 0;
	size_t len;

	side_init(&c, false);
	assert(kex_start(&c.k) == 0);

	while (size && ret >= 0) {
		len = 1 + data[0];
		if (len > size)
			len = size;

		/* A length that is a multiple of 4 stands for KEXINIT. */
		if (data[0] % 4 == 0)
			ret = give(&c.k, server_kexinit, server_kexinit_len);
		else if (len > 1)
			ret = give(&c.k, data + 1, len - 1);

		data += len;
		size -= len;
	}

	side_free(&c);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool ready;

	if (!ready) {
		setup();
		ready = true;
	}

	if (size < 1)
		return 0;

	switch (data[0] % 7) {
	case 0:
		fuzz_kexinit(data + 1, size - 1);
		break;
	case 1:
		fuzz_reply(data + 1, size - 1, false);
		break;
	case 2:
		fuzz_reply(data + 1, size - 1, true);
		break;
	case 3:
		fuzz_init(data + 1, size - 1);
		break;
	case 4:
		fuzz_ext_info(data + 1, size - 1);
		break;
	case 5:
		fuzz_run(data + 1, size - 1);
		break;
	case 6:
		fuzz_fields(data + 1, size - 1);
		break;
	}

	return 0;
}
