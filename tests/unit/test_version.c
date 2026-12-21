// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "core/version.h"
#include "util/mem.h"

/*
 * Feed @len bytes at @in all at once, and again one byte at a time;
 * both must give the same result, which is returned, with the bytes
 * used in *@used.
 */
static int feed(struct version *v, const void *in, size_t len,
		size_t *used)
{
	int ret, ret1 = -EAGAIN;
	const uint8_t *p = in;
	size_t total = 0, n;
	struct version one;

	version_init(v);
	ret = version_feed(v, p, len, used);

	version_init(&one);

	while (total < len && ret1 == -EAGAIN) {
		ret1 = version_feed(&one, p + total, 1, &n);
		CHECK_EQ(n, 1);
		total += n;
	}

	CHECK_EQ(ret1, ret);

	if (!ret) {
		CHECK_EQ(total, *used);
		CHECK(!strcmp(one.peer, v->peer));
	}

	return ret;
}

static int feed_str(struct version *v, const char *s)
{
	size_t used;

	return feed(v, s, strlen(s), &used);
}

/* @line, then @n of byte @c, then @tail. */
static int feed_long(struct version *v, const char *line, size_t n,
		     char c, const char *tail)
{
	static char s[VERSION_OTHER_LINE_MAX + 512];
	size_t len = strlen(line), used;

	CHECK(len + n + strlen(tail) <= sizeof(s));
	memcpy(s, line, len);
	memset(s + len, c, n);
	memcpy(s + len + n, tail, strlen(tail));

	return feed(v, s, len + n + strlen(tail), &used);
}

TEST(local)
{
	struct version v;
	const char *sw;
	struct buf b;
	size_t used;

	version_init(&v);
	CHECK(!strncmp(v.local, "SSH-2.0-macSSH_", 15));
	sw = v.local + strlen("SSH-2.0-");
	CHECK(!strchr(sw, '-'));
	CHECK(!strchr(sw, ' '));
	CHECK(strlen(v.local) <= VERSION_LINE_MAX);

	buf_init(&b, 1024);
	CHECK_EQ(version_put(&v, &b), 0);
	CHECK_EQ(b.len, strlen(v.local) + 2);
	CHECK_MEM(b.data, v.local, strlen(v.local));
	CHECK_MEM(b.data + b.len - 2, "\r\n", 2);

	/* Ours is a line we accept. */
	CHECK_EQ(feed(&v, b.data, b.len, &used), 0);
	CHECK_EQ(used, b.len);
	CHECK(!strcmp(v.peer, v.local));
	buf_free(&b);

	/* No room for the line end: nothing is added. */
	buf_init(&b, strlen(v.local) + 1);
	CHECK_EQ(version_put(&v, &b), -EMSGSIZE);
	CHECK_EQ(b.len, 0);
	buf_free(&b);
}

/* Comments after a space, printable ASCII, the line's length kept. */
TEST(comments)
{
	char room[VERSION_LINE_MAX + 2], own[VERSION_LINE_MAX + 1];
	static const char *const bad[] = {
		"a\r", "a\nb", "\x1b[m", "a\tb", "\x7f", "\xc3\xa6",
	};
	struct version v;
	size_t n;

	version_init(&v);
	strcpy(own, v.local);
	CHECK_EQ(version_set_comments(&v, ""), 0);
	CHECK(!strcmp(v.local, own));

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		CHECK_EQ(version_set_comments(&v, bad[i]), -EINVAL);
		CHECK(!strcmp(v.local, own));
	}

	/* As many as fit, then one more. */
	n = VERSION_LINE_MAX - strlen(own) - 1;
	memset(room, '~', n + 1);
	room[n + 1] = '\0';
	CHECK_EQ(version_set_comments(&v, room), -EMSGSIZE);
	CHECK(!strcmp(v.local, own));
	room[n] = '\0';
	CHECK_EQ(version_set_comments(&v, room), 0);
	CHECK_EQ(strlen(v.local), VERSION_LINE_MAX);

	/* A minus sign and spaces may be in them. */
	version_init(&v);
	CHECK_EQ(version_set_comments(&v, "a-b c"), 0);
	CHECK(!strncmp(v.local, own, strlen(own)));
	CHECK(!strcmp(v.local + strlen(own), " a-b c"));
}

TEST(accepted)
{
	static const struct {
		const char *in, *peer;
	} ok[] = {
		{ "SSH-2.0-OpenSSH_10.2\r\n", "SSH-2.0-OpenSSH_10.2" },
		{ "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
		  "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13" },
		/* A bare LF, as OpenSSH accepts. */
		{ "SSH-2.0-x\n", "SSH-2.0-x" },
		{ "SSH-1.99-OpenSSH_3.9\r\n", "SSH-1.99-OpenSSH_3.9" },
		/* A minus sign in the softwareversion: Apache MINA. */
		{ "SSH-2.0-SSHD-CORE-2.9.2\r\n", "SSH-2.0-SSHD-CORE-2.9.2" },
		{ "SSH-2.0-x \r\n", "SSH-2.0-x " },
		/* The last printable byte, in the softwareversion. */
		{ "SSH-2.0-a~b\r\n", "SSH-2.0-a~b" },
		/* Comments of any bytes but NUL and CR, kept as they are. */
		{ "SSH-2.0-x S\xc3\xb8ren\r\n", "SSH-2.0-x S\xc3\xb8ren" },
		{ "SSH-2.0-x a\tb\x01\x7f\x1b[31m\xff\r\n",
		  "SSH-2.0-x a\tb\x01\x7f\x1b[31m\xff" },
		{ "SSH-2.0-x  two-spaced -x\n", "SSH-2.0-x  two-spaced -x" },
		/* Lines before it, which may hold anything but NUL. */
		{ "hello\r\n\r\n\nSSH is not SSH-\r\nSSH\n\x01\xff\t\r x\r\n"
		  "SSH-2.0-y\r\n", "SSH-2.0-y" },
	};
	struct version v;

	for (size_t i = 0; i < ARRAY_SIZE(ok); i++) {
		size_t used;
		int ret;

		ret = feed(&v, ok[i].in, strlen(ok[i].in), &used);
		CHECK_EQ(ret, 0);
		CHECK_EQ(used, strlen(ok[i].in));
		CHECK(!strcmp(v.peer, ok[i].peer));

		if (ret)
			fprintf(stderr, "case %zu: %d\n", i, ret);
	}
}

TEST(refused)
{
	static const struct {
		const char *in;
		int err;
	} bad[] = {
		{ "SSH-1.5-x\r\n", -EPROTONOSUPPORT },
		{ "SSH-2.1-x\r\n", -EPROTONOSUPPORT },
		{ "SSH-2-x\r\n", -EPROTONOSUPPORT },
		{ "SSH--x\r\n", -EPROTONOSUPPORT },
		{ "SSH-2.0\r\n", -EBADMSG },
		{ "SSH-\r\n", -EBADMSG },
		{ "SSH-2.0-\r\n", -EBADMSG },
		{ "SSH-2.0- x\r\n", -EBADMSG },
		{ "SSH-2.0-a\tb\r\n", -EBADMSG },
		{ "SSH-2.0-a\rb\r\n", -EBADMSG },
		{ "SSH-2.0-a\r\r\n", -EBADMSG },
		{ "SSH-2.0-\x7f\r\n", -EBADMSG },
		{ "SSH-2.0-\xc3\xa9\r\n", -EBADMSG },
		/* The same in the protoversion; a CR in the comments. */
		{ "SSH-2.\x7f-x\r\n", -EBADMSG },
		{ "SSH-\t2.0-x\r\n", -EBADMSG },
		{ "SSH-2.0-x a\rb\r\n", -EBADMSG },
		{ "SSH-2.0-x a\r\r\n", -EBADMSG },
		/* A minus sign only in the comments: no softwareversion. */
		{ "SSH-2.0 a-b\r\n", -EBADMSG },
	};
	struct version v;

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		int ret = feed_str(&v, bad[i].in);

		CHECK_EQ(ret, bad[i].err);

		if (ret != bad[i].err)
			fprintf(stderr, "case %zu: %d\n", i, ret);
	}

	/* NUL, in the line, its comments, or before it. */
	CHECK_EQ(feed(&v, "SSH-2.0-a\0\r\n", 12, &(size_t){ 0 }), -EBADMSG);
	CHECK_EQ(feed(&v, "SSH-2.0-a b\0\r\n", 14, &(size_t){ 0 }),
		 -EBADMSG);
	CHECK_EQ(feed(&v, "x\0\nSSH-2.0-a\r\n", 14, &(size_t){ 0 }),
		 -EBADMSG);
}

TEST(limits)
{
	uint8_t s[8] = { 0 };
	struct version v;
	size_t used;

	/* The identification: 255 bytes with CR LF, no more. */
	CHECK_EQ(feed_long(&v, "SSH-2.0-", VERSION_LINE_MAX - 8, 'x', "\r\n"),
		 0);
	CHECK_EQ(strlen(v.peer), VERSION_LINE_MAX);
	CHECK_EQ(feed_long(&v, "SSH-2.0-", VERSION_LINE_MAX - 8, 'x', "\n"),
		 0);
	CHECK_EQ(feed_long(&v, "SSH-2.0-", VERSION_LINE_MAX - 7, 'x', "\r\n"),
		 -EMSGSIZE);
	CHECK_EQ(feed_long(&v, "SSH-2.0-", VERSION_LINE_MAX - 7, 'x', "\n"),
		 -EMSGSIZE);

	/* Found out before the line ends. */
	CHECK_EQ(feed_long(&v, "SSH-2.0-", VERSION_LINE_MAX - 6, 'x', ""),
		 -EMSGSIZE);
	CHECK_EQ(feed_long(&v, "SSH-2.0-", VERSION_LINE_MAX - 7, 'x', ""),
		 -EAGAIN);

	/* Other lines: as long as OpenSSH takes, no longer. */
	CHECK_EQ(feed_long(&v, "", VERSION_OTHER_LINE_MAX, 'x',
			   "\nSSH-2.0-y\r\n"), 0);
	CHECK_EQ(feed_long(&v, "", VERSION_OTHER_LINE_MAX + 1, 'x',
			   "\nSSH-2.0-y\r\n"), -EMSGSIZE);
	CHECK_EQ(feed_long(&v, "", VERSION_OTHER_LINE_MAX + 1, 'x', ""),
		 -EMSGSIZE);

	/* And as many. */
	CHECK_EQ(feed_long(&v, "", VERSION_OTHER_LINES_MAX, '\n',
			   "SSH-2.0-y\r\n"), 0);
	CHECK_EQ(feed_long(&v, "", VERSION_OTHER_LINES_MAX + 1, '\n',
			   "SSH-2.0-y\r\n"), -EMSGSIZE);

	/* Incomplete input waits; nothing is held back. */
	CHECK_EQ(feed_str(&v, ""), -EAGAIN);
	CHECK_EQ(feed(&v, "SSH-2.0-x\r", 10, &used), -EAGAIN);
	CHECK_EQ(used, 10);
	CHECK_EQ(feed_str(&v, "SSH-2.0-x"), -EAGAIN);
	CHECK_EQ(feed_str(&v, "banner\r\n"), -EAGAIN);

	/* What follows the line is left for the packet layer. */
	CHECK_EQ(feed(&v, "SSH-2.0-x\r\n\0\0\0\x0c", 15, &used), 0);
	CHECK_EQ(used, 11);
	CHECK_EQ(version_feed(&v, s, sizeof(s), &used), 0);
	CHECK_EQ(used, 0);

	/* An error stays. */
	CHECK_EQ(feed_str(&v, "SSH-1.5-x\r\n"), -EPROTONOSUPPORT);
	CHECK_EQ(version_feed(&v, (const uint8_t *)"SSH-2.0-x\r\n", 11, &used),
		 -EPROTONOSUPPORT);
	CHECK_EQ(used, 0);
}

int main(void)
{
	RUN(local);
	RUN(comments);
	RUN(accepted);
	RUN(refused);
	RUN(limits);

	return test_result();
}
