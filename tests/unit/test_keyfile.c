// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "client/hostkey.h"
#include "client/keyfile.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/mem.h"

/*
 * Made by OpenSSH 10.6p2: ssh-keygen -t mldsa44-ed25519 -C test, with
 * no passphrase and with "secret", the base64 wrapped at 64 rather
 * than 70. Test keys, used nowhere else.
 */
static const char plain_key[] =
	"-----BEGIN OPENSSH PRIVATE KEY-----\n"
	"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\n"
	"-----END OPENSSH PRIVATE KEY-----\n";

static const char enc_key[] =
	"-----BEGIN OPENSSH PRIVATE KEY-----\n"
	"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\n"
	"GNzJM3wQTQYtqjasnsFLXov1fJakFHckLrw=\n"
	"-----END OPENSSH PRIVATE KEY-----\n";
#define PLAIN_FP	"SHA256:UNRWzF59RjMNqFijjqfwJpjVDHAn7EYsMrGoDgVraY0"

#define BEGIN		"-----BEGIN OPENSSH PRIVATE KEY-----\n"
#define END		"-----END OPENSSH PRIVATE KEY-----\n"
#define TEXT_MAX	16384
#define BLOB_MAX	8192

static char dir[64];

/* The decoded contents of plain_key. */
static uint8_t plain_blob[BLOB_MAX];
static size_t plain_blob_len;

static void decode_plain(void)
{
	static char b64[TEXT_MAX];
	const char *s = plain_key + strlen(BEGIN);
	size_t n = 0;

	for (; strncmp(s, END, strlen(END)); s++) {
		if (*s != '\n')
			b64[n++] = *s;
	}
	CHECK_EQ(base64_decode(plain_blob, sizeof(plain_blob), &plain_blob_len,
			       b64, n), 0);
}

/* A key file holding the @len bytes of @blob. */
static int parse_blob(const uint8_t *blob, size_t len, struct keyfile *k)
{
	static char text[TEXT_MAX];
	size_t n = strlen(BEGIN);

	memcpy(text, BEGIN, n);
	CHECK_EQ(base64_encode(text + n, sizeof(text) - n - strlen(END) - 1,
			       blob, len, true), 0);
	n += strlen(text + n);
	text[n++] = '\n';
	memcpy(text + n, END, strlen(END));
	n += strlen(END);

	return keyfile_parse(text, n, k);
}

TEST(openssh_key)
{
	uint8_t sig[CRYPTO_SIG_LEN];
	char fp[HOSTKEY_FP_SIZE];
	struct crypto_sig_key *key;
	struct keyfile k;

	CHECK_EQ(keyfile_parse(plain_key, strlen(plain_key), &k), 0);
	CHECK_EQ(hostkey_fingerprint(k.pub, fp), 0);
	CHECK(!strcmp(fp, PLAIN_FP));
	CHECK(!strcmp(k.comment, "test"));
	/* It signs, and the public key checks it. */
	CHECK_EQ(crypto_sig_key_new(&key, k.priv, sizeof(k.priv)), 0);
	CHECK_EQ(crypto_sig_sign(key, "m", 1, sig, sizeof(sig)), 0);
	crypto_sig_key_free(key);
	CHECK_EQ(crypto_sig_verify(k.pub, sizeof(k.pub), "m", 1, sig,
				   sizeof(sig)), 0);
	keyfile_wipe(&k);

	/* With a passphrase: for ssh-agent. */
	CHECK_EQ(keyfile_parse(enc_key, strlen(enc_key), &k), -EKEYREJECTED);
	CHECK(!k.comment[0]);
}

TEST(text)
{
	static char text[TEXT_MAX];
	struct keyfile k;
	size_t n = 0;

	/* CR LF line ends, and text around the key. */
	n = snprintf(text, sizeof(text), "junk\r\n");
	for (const char *s = plain_key; *s; s++) {
		if (*s == '\n')
			text[n++] = '\r';
		text[n++] = *s;
	}
	n += snprintf(text + n, sizeof(text) - n, "more\n");
	CHECK_EQ(keyfile_parse(text, n, &k), 0);
	keyfile_wipe(&k);

	/* Every cut is refused. */
	for (size_t i = 0; i < strlen(plain_key) - 1; i++)
		CHECK(keyfile_parse(plain_key, i, &k) < 0);
	CHECK_EQ(keyfile_parse("", 0, &k), -EBADMSG);
	CHECK_EQ(keyfile_parse(BEGIN END, strlen(BEGIN END), &k), -EBADMSG);
	/* Whitespace inside the base64 is not base64. */
	snprintf(text, sizeof(text), "%s", plain_key);
	text[strlen(BEGIN) + 5] = ' ';
	CHECK_EQ(keyfile_parse(text, strlen(text), &k), -EBADMSG);
}

static bool is_zero(const void *p, size_t n)
{
	const uint8_t *b = p;

	for (size_t i = 0; i < n; i++) {
		if (b[i])
			return false;
	}

	return true;
}

/*
 * Any byte changed but in the comment, where it only changes that. Its
 * length 4 becoming 5 takes the one byte of padding into it.
 */
TEST(every_byte)
{
	static uint8_t blob[BLOB_MAX];
	struct keyfile k;
	size_t comment = 0;
	int err;

	/* The comment, "test", is followed by padding to the end. */
	for (size_t i = plain_blob_len - 4; i > 0; i--) {
		if (!memcmp(plain_blob + i, "test", 4)) {
			comment = i;
			break;
		}
	}
	CHECK(comment);
	for (size_t i = 0; i < plain_blob_len; i++) {
		memcpy(blob, plain_blob, plain_blob_len);
		blob[i] ^= 0x01;
		err = parse_blob(blob, plain_blob_len, &k);
		if (i >= comment - 1 && i < comment + 4) {
			CHECK_EQ(err, 0);
			CHECK(strcmp(k.comment, "test"));
		} else if (err >= 0) {
			fprintf(stderr, "byte %zu changed, but taken\n", i);
			CHECK(err < 0);
		} else {
			/* Nothing is left behind. */
			CHECK(is_zero(&k, sizeof(k)));
		}
		keyfile_wipe(&k);
	}
}

/* Files built here, for what OpenSSH does not write. */
static void put_header(struct buf *b, const char *cipher, uint32_t keys)
{
	CHECK_EQ(buf_put_bytes(b, "openssh-key-v1", sizeof("openssh-key-v1")),
		 0);
	CHECK_EQ(buf_put_cstring(b, cipher), 0);
	CHECK_EQ(buf_put_cstring(b, "none"), 0);
	CHECK_EQ(buf_put_cstring(b, ""), 0);
	CHECK_EQ(buf_put_u32(b, keys), 0);
}

/*
 * plain_key's key rebuilt with a private key of @priv_len bytes, a
 * comment of @comment_len bytes and @pad bytes of padding 1, 2, ...
 */
static int rebuilt(size_t priv_len, size_t comment_len, size_t pad,
		   struct keyfile *k)
{
	static uint8_t priv[CRYPTO_SIG_PRIV_LEN + 1];
	static char comment[2 * KEYFILE_COMMENT_MAX];
	struct buf b, pub, part;
	struct keyfile from;
	int err;

	CHECK_EQ(keyfile_parse(plain_key, strlen(plain_key), &from), 0);
	memcpy(priv, from.priv, sizeof(from.priv));
	memset(comment, 'c', sizeof(comment));
	buf_init(&b, BLOB_MAX);
	buf_init(&pub, BLOB_MAX);
	buf_init(&part, BLOB_MAX);
	put_header(&b, "none", 1);
	CHECK_EQ(buf_put_cstring(&pub, KEX_HOST_KEY_ALG), 0);
	CHECK_EQ(buf_put_string(&pub, from.pub, sizeof(from.pub)), 0);
	CHECK_EQ(buf_put_string(&b, pub.data, pub.len), 0);
	for (int i = 0; i < 2; i++)
		CHECK_EQ(buf_put_u32(&part, 7), 0);
	CHECK_EQ(buf_put_cstring(&part, KEX_HOST_KEY_ALG), 0);
	CHECK_EQ(buf_put_string(&part, from.pub, sizeof(from.pub)), 0);
	CHECK_EQ(buf_put_string(&part, priv, priv_len), 0);
	CHECK_EQ(buf_put_string(&part, comment, comment_len), 0);
	for (size_t i = 1; i <= pad; i++)
		CHECK_EQ(buf_put_u8(&part, i), 0);
	CHECK_EQ(buf_put_string(&b, part.data, part.len), 0);
	err = parse_blob(b.data, b.len, k);
	keyfile_wipe(&from);
	buf_free(&b);
	buf_free(&pub);
	buf_free(&part);

	return err;
}

/*
 * The private part as OpenSSH lays it out, and nothing else. It is
 * 1451 bytes before the comment, so with a comment of 4 one byte of
 * padding fills its last block.
 */
TEST(private_part)
{
	struct keyfile k;

	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN, 4, 1, &k), 0);
	CHECK(!strcmp(k.comment, "cccc"));
	keyfile_wipe(&k);
	/* No padding to a whole block, or a whole block more of it. */
	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN, 4, 0, &k), -EBADMSG);
	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN, 4, 9, &k), -EBADMSG);
	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN, 5, 0, &k), 0);
	keyfile_wipe(&k);
	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN, 5, 8, &k), -EBADMSG);
	/* A private key a byte longer. */
	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN + 1, 4, 0, &k), -EBADMSG);
	CHECK(is_zero(&k, sizeof(k)));
	/* A long comment is cut. */
	CHECK_EQ(rebuilt(CRYPTO_SIG_PRIV_LEN, 2 * KEYFILE_COMMENT_MAX - 3, 0,
			 &k), 0);
	CHECK_EQ(strlen(k.comment), KEYFILE_COMMENT_MAX);
	keyfile_wipe(&k);
}

TEST(built)
{
	static const uint8_t ed25519_pub[32];
	struct buf b, pub, priv;
	struct keyfile k;

	/* An Ed25519 key. */
	buf_init(&b, BLOB_MAX);
	buf_init(&pub, BLOB_MAX);
	buf_init(&priv, BLOB_MAX);
	put_header(&b, "none", 1);
	CHECK_EQ(buf_put_cstring(&pub, "ssh-ed25519"), 0);
	CHECK_EQ(buf_put_string(&pub, ed25519_pub, sizeof(ed25519_pub)), 0);
	CHECK_EQ(buf_put_string(&b, pub.data, pub.len), 0);
	for (int i = 0; i < 2; i++)
		CHECK_EQ(buf_put_u32(&priv, 7), 0);
	CHECK_EQ(buf_put_cstring(&priv, "ssh-ed25519"), 0);
	CHECK_EQ(buf_put_string(&b, priv.data, priv.len), 0);
	CHECK_EQ(parse_blob(b.data, b.len, &k), -ENOKEY);
	buf_free(&b);
	buf_free(&pub);
	buf_free(&priv);

	/* Other ciphers, other key counts. */
	buf_init(&b, BLOB_MAX);
	put_header(&b, "aes256-ctr", 1);
	CHECK_EQ(parse_blob(b.data, b.len, &k), -EKEYREJECTED);
	buf_free(&b);
	for (uint32_t n = 0; n <= 2; n += 2) {
		size_t head = sizeof("openssh-key-v1") + 3 * 4 + 4 + 4 + 4;

		buf_init(&b, BLOB_MAX);
		put_header(&b, "none", n);
		CHECK_EQ(buf_put_bytes(&b, plain_blob + head,
				       plain_blob_len - head), 0);
		CHECK_EQ(parse_blob(b.data, b.len, &k), -EBADMSG);
		buf_free(&b);
	}

	/* Anything after the private part. */
	memcpy(plain_blob + plain_blob_len, "\0", 1);
	CHECK_EQ(parse_blob(plain_blob, plain_blob_len + 1, &k), -EBADMSG);
}

static void put(const char *path, const char *text, size_t len, mode_t mode)
{
	FILE *f = fopen(path, "w");

	CHECK(f);
	if (!f)
		return;
	CHECK_EQ(fwrite(text, 1, len, f), len);
	fclose(f);
	CHECK_EQ(chmod(path, mode), 0);
}

TEST(read)
{
	static char big[KEYFILE_SIZE_MAX + 1];
	char path[sizeof(dir) + 8];
	struct keyfile k;

	snprintf(path, sizeof(path), "%s/key", dir);
	put(path, plain_key, strlen(plain_key), 0600);
	CHECK_EQ(keyfile_read(path, &k), 0);
	CHECK(!strcmp(k.comment, "test"));
	keyfile_wipe(&k);
	/* Others may read it: refused, as OpenSSH does. */
	CHECK_EQ(chmod(path, 0640), 0);
	CHECK_EQ(keyfile_read(path, &k), -EPERM);
	CHECK_EQ(chmod(path, 0602), 0);
	CHECK_EQ(keyfile_read(path, &k), -EPERM);
	CHECK_EQ(chmod(path, 0400), 0);
	CHECK_EQ(keyfile_read(path, &k), 0);
	keyfile_wipe(&k);
	unlink(path);
	CHECK_EQ(keyfile_read(path, &k), -ENOENT);

	memset(big, '\n', sizeof(big));
	put(path, big, sizeof(big), 0600);
	CHECK_EQ(keyfile_read(path, &k), -EFBIG);
	put(path, big, sizeof(big) - 1, 0600);
	CHECK_EQ(keyfile_read(path, &k), -EBADMSG);
	unlink(path);
}

int main(void)
{
	char cmd[96];

	strcpy(dir, "/tmp/test_keyfile.XXXXXX");
	if (crypto_init() || !mkdtemp(dir))
		return EXIT_FAILURE;
	decode_plain();
	RUN(openssh_key);
	RUN(text);
	RUN(every_byte);
	RUN(built);
	RUN(private_part);
	RUN(read);
	crypto_exit();
	snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
	CHECK_EQ(system(cmd), 0);

	return test_result();
}
