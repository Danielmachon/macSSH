// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The agent client against a fake agent: a child that takes one
 * connection, checks each request it gets and gives a scripted reply.
 */

#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/agent.h"
#include "client/hostkey.h"
#include "core/kex.h"
#include "util/buf.h"
#include "util/mem.h"

#define STEPS_MAX	4
#define MSG_MAX		(512 * 1024)

static char dir[TEST_DIR_MAX], sock_path[TEST_DIR_MAX + 16];
static uint8_t pub_a[CRYPTO_SIG_PUB_LEN], pub_b[CRYPTO_SIG_PUB_LEN];

/* What the fake agent must get, if anything, and what it sends back. */
struct step {
	struct buf want;	/* empty: not checked */
	struct buf reply;	/* sent as it is, length and all */
};

struct script {
	struct step step[STEPS_MAX];
	size_t n;
};

static struct step *add_step(struct script *s)
{
	struct step *st = &s->step[s->n++];

	buf_init(&st->want, MSG_MAX);
	buf_init(&st->reply, MSG_MAX);

	return st;
}

/* Frame the message @m, a type and contents, with its length. */
static void framed(struct buf *out, const struct buf *m)
{
	CHECK_EQ(buf_put_u32(out, m->len), 0);
	CHECK_EQ(buf_put_bytes(out, m->data, m->len), 0);
}

static void free_script(struct script *s)
{
	for (size_t i = 0; i < s->n; i++) {
		buf_free(&s->step[i].want);
		buf_free(&s->step[i].reply);
	}

	s->n = 0;
}

static int read_n(int fd, uint8_t *p, size_t n)
{
	while (n) {
		ssize_t got = read(fd, p, n);

		if (got <= 0)
			return -1;

		p += got;
		n -= got;
	}

	return 0;
}

/* The child: serve @s on one connection; exit 0 if all was as wanted. */
static void serve(int lfd, const struct script *s)
{
	int fd = accept(lfd, NULL, NULL);
	static uint8_t msg[MSG_MAX];
	uint8_t len[BUF_U32_LEN];

	if (fd < 0)
		_exit(2);

	for (size_t i = 0; i < s->n; i++) {
		const struct step *st = &s->step[i];
		uint32_t n;

		if (read_n(fd, len, sizeof(len)))
			_exit(3);

		n = buf_load_u32(len);
		if (n > sizeof(msg) || read_n(fd, msg, n))
			_exit(4);

		if (st->want.len &&
		    (n != st->want.len || memcmp(msg, st->want.data, n)))
			_exit(5);

		if (st->reply.len &&
		    write(fd, st->reply.data, st->reply.len) !=
		    (ssize_t)st->reply.len)
			_exit(6);
	}

	close(fd);
	_exit(0);
}

/* Start the fake agent on @s and connect to it. */
static pid_t start(struct agent *a, const struct script *s)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	pid_t pid;

	/* main() made sure it fits. */
	memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
	unlink(sock_path);
	CHECK(lfd >= 0);
	CHECK_EQ(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)), 0);
	CHECK_EQ(listen(lfd, 1), 0);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid)
		serve(lfd, s);

	close(lfd);
	CHECK_EQ(agent_open(a, sock_path), 0);

	return pid;
}

/* Close, and whether the fake agent got what it wanted. */
static int finish(struct agent *a, pid_t pid)
{
	int status;

	agent_close(a);

	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;

	return WEXITSTATUS(status);
}

static void put_key(struct buf *m, const char *type, const uint8_t *key,
		    size_t len, const char *comment)
{
	struct buf blob;

	buf_init(&blob, MSG_MAX);
	CHECK_EQ(buf_put_cstring(&blob, type), 0);
	CHECK_EQ(buf_put_string(&blob, key, len), 0);
	CHECK_EQ(buf_put_string(m, blob.data, blob.len), 0);
	CHECK_EQ(buf_put_cstring(m, comment), 0);
	buf_free(&blob);
}

/* An identities answer: @count, then the keys, then @extra bytes. */
static void answer(struct step *st, uint32_t count, bool keys, size_t extra)
{
	static const uint8_t ed25519[32];
	struct buf m;

	buf_init(&m, MSG_MAX);
	CHECK_EQ(buf_put_u8(&m, 12), 0);
	CHECK_EQ(buf_put_u32(&m, count), 0);

	if (keys) {
		put_key(&m, "ssh-ed25519", ed25519, sizeof(ed25519), "e");
		put_key(&m, KEX_HOST_KEY_ALG, pub_a, sizeof(pub_a), "a");
		put_key(&m, KEX_HOST_KEY_ALG, pub_b, sizeof(pub_b), "b");
	}

	for (size_t i = 0; i < extra; i++)
		CHECK_EQ(buf_put_u8(&m, 0), 0);

	framed(&st->reply, &m);
	buf_free(&m);
}

/* A reply longer than any taken, of which only the length is read. */
static void huge(struct step *st);

static int keys_with(void (*make)(struct step *), size_t max,
		     struct agent_key *keys, size_t *n)
{
	struct script s = { 0 };
	struct step *st;
	struct agent a;
	pid_t pid;
	int err;

	st = add_step(&s);
	CHECK_EQ(buf_put_u8(&st->want, 11), 0);
	make(st);
	pid = start(&a, &s);
	err = agent_keys(&a, keys, max, n);

	/* A reply out of step closes the socket: no later one is read. */
	if (err == -ECONNRESET || (err == -EBADMSG && make == huge)) {
		CHECK_EQ(a.fd, -1);
		CHECK_EQ(agent_keys(&a, keys, max, n), -ENOTCONN);
	} else {
		CHECK(a.fd >= 0);
	}

	CHECK_EQ(finish(&a, pid), 0);
	free_script(&s);

	return err;
}

static void good(struct step *st)
{
	answer(st, 3, true, 0);
}

static void short_count(struct step *st)
{
	answer(st, 4, true, 0);
}

static void trailing(struct step *st)
{
	answer(st, 3, true, 1);
}

/* More keys than OpenSSH takes, each a short Ed25519 one. */
static void too_many(struct step *st)
{
	static const uint8_t ed25519[32];
	struct buf m;

	buf_init(&m, MSG_MAX);
	CHECK_EQ(buf_put_u8(&m, 12), 0);
	CHECK_EQ(buf_put_u32(&m, AGENT_KEYS_MAX + 1), 0);

	for (int i = 0; i <= AGENT_KEYS_MAX; i++)
		put_key(&m, "ssh-ed25519", ed25519, sizeof(ed25519), "");

	framed(&st->reply, &m);
	buf_free(&m);
}

static void long_comment(struct step *st)
{
	char comment[AGENT_COMMENT_MAX + 2];
	struct buf m;

	memset(comment, 'c', sizeof(comment) - 1);
	comment[sizeof(comment) - 1] = '\0';
	buf_init(&m, MSG_MAX);
	CHECK_EQ(buf_put_u8(&m, 12), 0);
	CHECK_EQ(buf_put_u32(&m, 1), 0);
	put_key(&m, KEX_HOST_KEY_ALG, pub_a, sizeof(pub_a), comment);
	framed(&st->reply, &m);
	buf_free(&m);
}

static void failure(struct step *st)
{
	CHECK_EQ(buf_put_bytes(&st->reply, "\0\0\0\1\5", 5), 0);
}

static void failure2(struct step *st)
{
	CHECK_EQ(buf_put_bytes(&st->reply, "\0\0\0\1\x1e", 5), 0);
}

static void failure_com(struct step *st)
{
	CHECK_EQ(buf_put_bytes(&st->reply, "\0\0\0\1\x66", 5), 0);
}

static void other_type(struct step *st)
{
	CHECK_EQ(buf_put_bytes(&st->reply, "\0\0\0\1\x0e", 5), 0);
}

static void empty(struct step *st)
{
	CHECK_EQ(buf_put_bytes(&st->reply, "\0\0\0\0", 4), 0);
}

static void huge(struct step *st)
{
	CHECK_EQ(buf_put_u32(&st->reply, AGENT_REPLY_MAX + 1), 0);
}

static void cut(struct step *st)
{
	CHECK_EQ(buf_put_bytes(&st->reply, "\0\0\0\x09\x0c\0\0", 7), 0);
}

static void bad_key(struct step *st)
{
	struct buf m;

	buf_init(&m, MSG_MAX);
	CHECK_EQ(buf_put_u8(&m, 12), 0);
	CHECK_EQ(buf_put_u32(&m, 1), 0);
	put_key(&m, KEX_HOST_KEY_ALG, pub_a, sizeof(pub_a) - 1, "a");
	framed(&st->reply, &m);
	buf_free(&m);
}

TEST(keys)
{
	struct agent_key keys[3];
	static const struct {
		void (*make)(struct step *st);
		int err;
	} bad[] = {
		{ short_count, -EBADMSG }, { trailing, -EBADMSG },
		{ too_many, -EBADMSG }, { failure, -EPERM },
		{ failure2, -EPERM }, { failure_com, -EPERM },
		{ other_type, -EBADMSG }, { empty, -EBADMSG },
		{ huge, -EBADMSG }, { cut, -ECONNRESET },
		{ bad_key, -EBADMSG },
	};
	size_t n;

	/* The Ed25519 key is passed over. */
	CHECK_EQ(keys_with(good, ARRAY_SIZE(keys), keys, &n), 0);
	CHECK_EQ(n, 2);
	CHECK_MEM(keys[0].pub, pub_a, sizeof(pub_a));
	CHECK(!strcmp(keys[0].comment, "a"));
	CHECK_MEM(keys[1].pub, pub_b, sizeof(pub_b));
	CHECK(!strcmp(keys[1].comment, "b"));

	/* No more than asked for. */
	CHECK_EQ(keys_with(good, 1, keys, &n), 0);
	CHECK_EQ(n, 1);
	CHECK(!strcmp(keys[0].comment, "a"));
	CHECK_EQ(keys_with(long_comment, 1, keys, &n), 0);
	CHECK_EQ(strlen(keys[0].comment), AGENT_COMMENT_MAX);

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		n = 1;
		CHECK_EQ(keys_with(bad[i].make, ARRAY_SIZE(keys), keys, &n),
			 bad[i].err);
		CHECK_EQ(n, 0);
	}
}

/* A sign request for pub_a over "data", answered with @sig_blob. */
static int sign_with(const struct buf *reply, uint8_t *sig)
{
	uint8_t blob[HOSTKEY_BLOB_LEN];
	struct script s = { 0 };
	struct step *st;
	struct agent a;
	pid_t pid;
	int err;

	st = add_step(&s);

	hostkey_blob(pub_a, blob);
	CHECK_EQ(buf_put_u8(&st->want, 13), 0);
	CHECK_EQ(buf_put_string(&st->want, blob, sizeof(blob)), 0);
	CHECK_EQ(buf_put_cstring(&st->want, "data"), 0);
	CHECK_EQ(buf_put_u32(&st->want, 0), 0);
	CHECK_EQ(buf_put_bytes(&st->reply, reply->data, reply->len), 0);
	pid = start(&a, &s);
	err = agent_sign(&a, pub_a, "data", 4, sig);
	CHECK_EQ(finish(&a, pid), 0);
	free_script(&s);

	return err;
}

/* A sign response with a signature blob of @alg and @len bytes. */
static void response(struct buf *out, uint8_t type, const char *alg,
		     size_t len, size_t extra)
{
	static uint8_t sig[CRYPTO_SIG_LEN + 1] = { 0x5a };
	struct buf m, blob;

	buf_init(&m, MSG_MAX);
	buf_init(&blob, MSG_MAX);
	CHECK_EQ(buf_put_u8(&m, type), 0);
	CHECK_EQ(buf_put_cstring(&blob, alg), 0);
	CHECK_EQ(buf_put_string(&blob, sig, len), 0);
	CHECK_EQ(buf_put_string(&m, blob.data, blob.len), 0);

	for (size_t i = 0; i < extra; i++)
		CHECK_EQ(buf_put_u8(&m, 0), 0);

	framed(out, &m);
	buf_free(&m);
	buf_free(&blob);
}

TEST(sign)
{
	uint8_t sig[CRYPTO_SIG_LEN];
	static const struct {
		uint8_t type;
		const char *alg;
		size_t len, extra;
		int err;
	} cases[] = {
		{ 14, KEX_HOST_KEY_ALG, CRYPTO_SIG_LEN, 0, 0 },
		{ 14, KEX_HOST_KEY_ALG, CRYPTO_SIG_LEN - 1, 0, -EBADMSG },
		{ 14, KEX_HOST_KEY_ALG, CRYPTO_SIG_LEN + 1, 0, -EBADMSG },
		{ 14, "ssh-ed25519", CRYPTO_SIG_LEN, 0, -EBADMSG },
		{ 14, KEX_HOST_KEY_ALG, CRYPTO_SIG_LEN, 1, -EBADMSG },
		{ 12, KEX_HOST_KEY_ALG, CRYPTO_SIG_LEN, 0, -EBADMSG },
		{ 5, KEX_HOST_KEY_ALG, CRYPTO_SIG_LEN, 0, -EPERM },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct buf reply;

		buf_init(&reply, MSG_MAX);
		response(&reply, cases[i].type, cases[i].alg, cases[i].len,
			 cases[i].extra);
		memset(sig, 0, sizeof(sig));
		CHECK_EQ(sign_with(&reply, sig), cases[i].err);

		if (cases[i].err)
			CHECK_EQ(sig[0], 0);
		else
			CHECK_EQ(sig[0], 0x5a);

		buf_free(&reply);
	}
}

/* The lowest descriptor free now. */
static int next_fd(void)
{
	int fd = dup(STDIN_FILENO);

	close(fd);

	return fd;
}

TEST(open)
{
	struct sockaddr_un addr;
	char path[sizeof(addr.sun_path) + 1];
	int fd = next_fd();
	struct agent a;

	/* Nothing is left open. A socket's name is short: so is dir. */
	CHECK((size_t)snprintf(path, sizeof(path), "%s/none", dir) <
	      sizeof(path));
	CHECK_EQ(agent_open(&a, path), -ENOENT);
	CHECK_EQ(a.fd, -1);
	CHECK_EQ(next_fd(), fd);

	/* The longest a socket's name can be, and one more. */
	memset(path, 'a', sizeof(path) - 1);
	path[0] = '/';
	path[sizeof(path) - 2] = '\0';
	CHECK_EQ(agent_open(&a, path), -ENOENT);
	path[sizeof(path) - 2] = 'a';
	path[sizeof(path) - 1] = '\0';
	CHECK_EQ(agent_open(&a, path), -ENAMETOOLONG);
	agent_close(&a);
}

int main(void)
{
	struct sockaddr_un addr;

	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_agent");
	snprintf(sock_path, sizeof(sock_path), "%s/agent.sock", dir);

	/* AF_UNIX takes short names only. */
	if (strlen(sock_path) >= sizeof(addr.sun_path)) {
		fprintf(stderr, "%s is too long for a socket's name: set "
			"TMPDIR shorter\n", sock_path);
		return EXIT_FAILURE;
	}

	if (crypto_init())
		return EXIT_FAILURE;

	memset(pub_a, 0xa, sizeof(pub_a));
	memset(pub_b, 0xb, sizeof(pub_b));
	RUN(keys);
	RUN(sign);
	RUN(open);
	crypto_exit();

	return test_result();
}
