// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Connecting through a proxy, with the proxy at the other end of a
 * memory transport. The bytes are those of RFC 1928, RFC 1929, the
 * SOCKS 4 and 4A notes, and RFC 9110's CONNECT.
 */

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "test.h"
#include "transport/proxy.h"
#include "util/mem.h"

#define GREETING	"SSH-2.0-far\r\n"
#define USER_AGENT	"User-Agent: macSSH/" MACSSH_VERSION "\r\n"
#define STEPS_MAX	5
#define SLOW_MS		7
#define NAME_64	\
	"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"
#define NAME_255	NAME_64 NAME_64 NAME_64 \
	"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"

/* Bytes, which may have NULs in them. */
struct bytes {
	const char *p;
	size_t len;
};

#define B(s)	{ s, sizeof(s) - 1 }

/* What must have come from us, all of it, and what the proxy says then. */
struct step {
	struct bytes want, say;
};

static const struct proxy_opts socks4 = { PROXY_SOCKS4, NULL, NULL };
static const struct proxy_opts socks4_user = { PROXY_SOCKS4, "me", NULL };
static const struct proxy_opts socks5 = { PROXY_SOCKS5, NULL, NULL };
static const struct proxy_opts socks5_user = { PROXY_SOCKS5, "me", "pw" };
static const struct proxy_opts http = { PROXY_HTTP, NULL, NULL };
static const struct proxy_opts http_user = { PROXY_HTTP, "Aladdin",
					     "open sesame" };

static void write_all(struct transport *t, const char *p, size_t len)
{
	while (len) {
		ssize_t n = transport_write(t, p, len);

		CHECK(n > 0);

		if (n <= 0)
			return;

		p += n;
		len -= n;
	}
}

/*
 * Go through @steps, @chunk bytes at a time or all at once for 0.
 * Returns what the transport ends with, and why in @why; without it,
 * none is expected, and the server's first line comes together with the
 * proxy's last word.
 */
static int run(const struct proxy_opts *o, const char *host,
	       unsigned int port, const struct step *steps, size_t chunk,
	       char why[TRANSPORT_WHY_MAX])
{
	struct transport_memory_opts mo = { 0, chunk, chunk };
	struct transport *us, *proxy, *t;
	char got[2048], back[64];
	size_t len = 0;
	int err;

	CHECK_EQ(transport_memory_pair(&us, &proxy, &mo), 0);
	CHECK_EQ(transport_connect(proxy), 0);
	err = transport_proxy_new(&t, us, o, host, port);
	if (err) {
		CHECK(!t);
		transport_close(proxy);
		return err;
	}

	err = transport_connect(t);

	for (int turns = 0; !err && steps->want.p && turns < 100000; turns++) {
		ssize_t n;

		/* Nothing of ours goes to the proxy as the server's. */
		CHECK_EQ(transport_state(t), TRANSPORT_CONNECTING);
		CHECK_EQ(transport_write(t, "x", 1), -EAGAIN);
		CHECK_EQ(transport_read(t, back, 1), -EAGAIN);
		n = transport_read(proxy, got + len, sizeof(got) - len);

		if (n > 0) {
			len += n;
		} else if (len == steps->want.len) {
			CHECK_MEM(got, steps->want.p, len);
			len = 0;

			if (steps->say.p)
				write_all(proxy, steps->say.p, steps->say.len);
			else
				transport_close(proxy);

			if (!steps->say.p)
				proxy = NULL;

			steps++;

			if (!steps->want.p && !why)
				write_all(proxy, GREETING, strlen(GREETING));
		}

		err = transport_process(t, NULL, 0);
	}

	CHECK(!steps->want.p || err);

	/* The rest is the server's, whole; and ours goes to it as it is. */
	if (!err) {
		CHECK_EQ(transport_state(t), TRANSPORT_OPEN);

		while (len < strlen(GREETING)) {
			ssize_t n = transport_read(t, back + len,
						   sizeof(back) - len);

			CHECK(n > 0);

			if (n <= 0)
				break;

			len += n;
		}

		CHECK_EQ(len, strlen(GREETING));
		CHECK_MEM(back, GREETING, len);
		CHECK_EQ(transport_read(t, back, 1), -EAGAIN);
		CHECK_EQ(transport_write(t, "y", 1), 1);
		CHECK_EQ(transport_read(proxy, back, sizeof(back)), 1);
		CHECK_EQ(back[0], 'y');
	} else {
		CHECK_EQ(transport_state(t), TRANSPORT_FAILED);
	}

	if (why)
		snprintf(why, TRANSPORT_WHY_MAX, "%s", transport_why(t));
	else
		CHECK(!transport_why(t)[0]);

	transport_close(t);
	transport_close(proxy);

	return err;
}

#define SOCKS5_HELLO	{ B("\5\1\0"), B("\5\0") }
#define SOCKS5_NAMED	B("\5\1\0\3\1h\0\26")
#define CONNECT_H	B("CONNECT h:22 HTTP/1.1\r\nHost: h:22\r\n" \
			  USER_AGENT "\r\n")

TEST(connects)
{
	static const size_t chunks[] = { 0, 1, 7 };
	static const struct {
		const struct proxy_opts *o;
		const char *host;
		unsigned int port;
		struct step steps[STEPS_MAX];
	} cases[] = {
		/* A number is SOCKS 4, a name 4A. */
		{ &socks4, "1.2.3.4", 0x1234, {
			{ B("\4\1\x12\x34\1\2\3\4\0"),
			  B("\0\x5a\xff\xff\xff\xff\xff\xff") } } },
		{ &socks4_user, "example.org", 22, {
			{ B("\4\1\0\26\0\0\0\1me\0example.org\0"),
			  B("\0\x5a\0\0\0\0\0\0") } } },

		/* Numbers a proxy would take for the mark of a name, or not. */
		{ &socks4, "0.0.0.7", 22, {
			{ B("\4\1\0\26\0\0\0\1\0" "0.0.0.7\0"),
			  B("\0\x5a\0\0\0\0\0\0") } } },
		{ &socks4, "0.0.0.0", 22, {
			{ B("\4\1\0\26\0\0\0\0\0"),
			  B("\0\x5a\0\0\0\0\0\0") } } },
		{ &socks4, "0.0.1.7", 22, {
			{ B("\4\1\0\26\0\0\1\7\0"),
			  B("\0\x5a\0\0\0\0\0\0") } } },

		{ &socks5, "h", 22, {
			SOCKS5_HELLO,
			{ SOCKS5_NAMED, B("\5\0\0\1\1\2\3\4\0\1") } } },
		{ &socks5, "1.2.3.4", 0xffff, {
			SOCKS5_HELLO,
			{ B("\5\1\0\1\1\2\3\4\xff\xff"),
			  B("\5\0\0\4" "0123456789abcdef" "\0\1") } } },
		{ &socks5, "::1", 22, {
			SOCKS5_HELLO,
			{ B("\5\1\0\4\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1\0\26"),
			  B("\5\0\0\3\0\0\1") } } },
		{ &socks5, NAME_255, 22, {
			SOCKS5_HELLO,
			{ B("\5\1\0\3\xff" NAME_255 "\0\26"),
			  B("\5\0\0\3\xff" NAME_255 "\0\1") } } },

		/* A login only if the proxy asks for one. */
		{ &socks5_user, "h", 22, {
			{ B("\5\2\0\2"), B("\5\0") },
			{ SOCKS5_NAMED, B("\5\0\0\1\0\0\0\0\0\0") } } },
		{ &socks5_user, "h", 22, {
			{ B("\5\2\0\2"), B("\5\2") },
			{ B("\1\2me\2pw"), B("\1\0") },
			{ SOCKS5_NAMED, B("\5\0\0\1\0\0\0\0\0\0") } } },

		{ &http, "h", 22, {
			{ CONNECT_H, B("HTTP/1.1 200 OK\r\n\r\n") } } },
		{ &http, "::1", 2222, {
			{ B("CONNECT [::1]:2222 HTTP/1.1\r\n"
			    "Host: [::1]:2222\r\n" USER_AGENT "\r\n"),
			  B("HTTP/1.0 299\nContent-Length: 5\n"
			    "Transfer-Encoding: chunked\n\n") } } },

		/* RFC 7617's example, and an answer before the answer. */
		{ &http_user, "h", 22, {
			{ B("CONNECT h:22 HTTP/1.1\r\nHost: h:22\r\n"
			    USER_AGENT "Proxy-Authorization: Basic "
			    "QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"),
			  B("HTTP/1.1 100 Continue\r\nA: b\r\n\r\n"
			    "HTTP/1.1 102 \r\n\r\n"
			    "HTTP/1.1 200 Fine\r\nX: " NAME_255 NAME_255
			    NAME_255 "\r\n\r\n") } } },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		for (size_t k = 0; k < ARRAY_SIZE(chunks); k++) {
			CHECK_EQ(run(cases[i].o, cases[i].host, cases[i].port,
				     cases[i].steps, chunks[k], NULL), 0);
		}
	}
}

#define SAYS_NO(code)	{ SOCKS5_HELLO, { SOCKS5_NAMED, \
			  B("\5" code "\0\1\0\0\0\0\0\0") } }
#define ANSWERS(s)	{ { CONNECT_H, B(s) } }

TEST(refusals)
{
	char why[TRANSPORT_WHY_MAX];
	static const struct {
		const struct proxy_opts *o;
		struct step steps[STEPS_MAX];
		int err;
		const char *why;
	} cases[] = {
		{ &socks4, { { B("\4\1\0\26\0\0\0\1\0h\0"),
			       B("\0\x5b\0\0\0\0\0\0") } },
		  -ECONNREFUSED, "did not connect us: refused or failed" },
		{ &socks4, { { B("\4\1\0\26\0\0\0\1\0h\0"),
			       B("\4\x5a\0\0\0\0\0\0") } },
		  -EPROTO, "is not a proxy of that kind" },
		{ &socks4, { { B("\4\1\0\26\0\0\0\1\0h\0"), { NULL, 0 } } },
		  -ECONNRESET, "proxy " },

		{ &socks5, SAYS_NO("\1"), -ECONNREFUSED, ": it failed" },
		{ &socks5, SAYS_NO("\2"), -ECONNREFUSED, "not allowed" },
		{ &socks5, SAYS_NO("\3"), -ECONNREFUSED, "network unreach" },
		{ &socks5, SAYS_NO("\4"), -ECONNREFUSED, "host unreachable" },
		{ &socks5, SAYS_NO("\5"), -ECONNREFUSED, "connection refused" },
		{ &socks5, SAYS_NO("\6"), -ECONNREFUSED, "TTL expired" },
		{ &socks5, SAYS_NO("\7"), -ECONNREFUSED, "it cannot connect" },
		{ &socks5, SAYS_NO("\10"), -ECONNREFUSED, "kind of address" },
		{ &socks5, SAYS_NO("\xff"), -ECONNREFUSED, ": it failed" },
		{ &socks5, { SOCKS5_HELLO,
			     { SOCKS5_NAMED, B("\5\0\0\2\0\0\0\0\0\0") } },
		  -EPROTO, "is not a proxy" },
		{ &socks5, { SOCKS5_HELLO,
			     { SOCKS5_NAMED, B("\4\0\0\1\0\0\0\0\0\0") } },
		  -EPROTO, "is not a proxy" },
		{ &socks5, { { B("\5\1\0"), B("\5\xff") } },
		  -EACCES, "asks for a user name and password" },
		{ &socks5, { { B("\5\1\0"), B("\4\0") } },
		  -EPROTO, "is not a proxy" },

		/* Methods that we did not offer. */
		{ &socks5, { { B("\5\1\0"), B("\5\2") } },
		  -EPROTO, "is not a proxy" },
		{ &socks5_user, { { B("\5\2\0\2"), B("\5\1") } },
		  -EPROTO, "is not a proxy" },
		{ &socks5_user, { { B("\5\2\0\2"), B("\5\xff") } },
		  -EACCES, "did not take the user name and password" },
		{ &socks5_user, { { B("\5\2\0\2"), B("\5\2") },
				  { B("\1\2me\2pw"), B("\1\1") } },
		  -EACCES, "did not take the user name and password" },
		{ &socks5_user, { { B("\5\2\0\2"), B("\5\2") },
				  { B("\1\2me\2pw"), B("\5\0") } },
		  -EPROTO, "is not a proxy" },

		{ &http, ANSWERS("HTTP/1.1 403 For\33bidden\r\n"),
		  -ECONNREFUSED, "did not connect us: 403 For\33bidden" },
		{ &http, ANSWERS("HTTP/1.1 502\r\n"), -ECONNREFUSED,
		  "did not connect us: 502" },
		{ &http, ANSWERS("HTTP/1.1 300 x\n"), -ECONNREFUSED, ": 300" },
		{ &http, ANSWERS("HTTP/1.1 407 Who\r\n"), -EACCES,
		  "asks for a user name and password" },
		{ &http, ANSWERS("HTTP/1.1 099 x\r\n"), -EPROTO,
		  "not a proxy" },
		{ &http, ANSWERS("HTTP/1.1 20 x\r\n"), -EPROTO, "not a proxy" },
		{ &http, ANSWERS("HTTP/1.1 2000 x\r\n"), -EPROTO,
		  "not a proxy" },
		{ &http, ANSWERS("HTTP/1.1  200 x\r\n"), -EPROTO,
		  "not a proxy" },
		{ &http, ANSWERS("HTTP/1.1x200 x\r\n"), -EPROTO,
		  "not a proxy" },
		{ &http, ANSWERS("HTTP/1.1 2x0 x\r\n"), -EPROTO,
		  "not a proxy" },
		{ &http, ANSWERS("HTTP/1.x 200 x\r\n"), -EPROTO,
		  "not a proxy" },
		{ &http, ANSWERS("HTTP/1. 200 x\r\n"), -EPROTO, "not a proxy" },
		{ &http, ANSWERS("HTTP/2 200 x\r\n"), -EPROTO, "not a proxy" },
		{ &http, ANSWERS("SSH-2.0-x\r\n"), -EPROTO, "not a proxy" },
		{ &http, ANSWERS("\r\n"), -EPROTO, "not a proxy" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		for (size_t chunk = 0; chunk < 2; chunk++) {
			CHECK_EQ(run(cases[i].o, "h", 22, cases[i].steps,
				     chunk, why), cases[i].err);

			if (!strstr(why, cases[i].why)) {
				fprintf(stderr, "%zu: \"%s\"\n", i, why);
				CHECK(!"why");
			}
		}
	}
}

/* Headers without an end are not read for ever. */
TEST(endless)
{
	struct transport *us, *proxy, *t;
	char junk[1024];
	int err;

	memset(junk, 'j', sizeof(junk));
	CHECK_EQ(transport_memory_pair(&us, &proxy, NULL), 0);
	CHECK_EQ(transport_connect(proxy), 0);
	CHECK_EQ(transport_proxy_new(&t, us, &http, "h", 22), 0);
	err = transport_connect(t);
	write_all(proxy, "HTTP/1.1 200 OK\r\n", 17);

	for (int i = 0; !err && i < 15; i++) {
		write_all(proxy, junk, sizeof(junk));
		err = transport_process(t, NULL, 0);
	}

	CHECK_EQ(err, 0);
	write_all(proxy, junk, sizeof(junk));
	CHECK_EQ(transport_process(t, NULL, 0), -EPROTO);
	transport_close(t);
	transport_close(proxy);
}

/* What a proxy cannot be sent, and what would end a line of ours. */
TEST(unfit)
{
	static const struct {
		struct proxy_opts o;
		const char *host;
		unsigned int port;
		int err;
	} cases[] = {
		{ { PROXY_HTTP, NULL, NULL }, "", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "h\r\nX: y", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "h y", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "h\177", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "a/b", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "a<b", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "a^b", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "a%41", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "b\303\274cher", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "a:b", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "fe80::1%eth0", 22, -EINVAL },
		{ { PROXY_SOCKS5, NULL, NULL }, "fe80::1%eth0", 22, -EINVAL },
		{ { PROXY_SOCKS4, NULL, NULL }, "a/b", 22, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "h", 0, -EINVAL },
		{ { PROXY_HTTP, NULL, NULL }, "h", 65536, -EINVAL },
		{ { PROXY_SOCKS5, NULL, NULL }, NAME_255 "n", 22, -EINVAL },
		{ { PROXY_SOCKS4, NULL, NULL }, "::1", 22, -EAFNOSUPPORT },
		{ { PROXY_SOCKS4, "u", "p" }, "h", 22, -EINVAL },
		{ { PROXY_SOCKS4, "", NULL }, "h", 22, -EINVAL },
		{ { PROXY_SOCKS4, NULL, "p" }, "h", 22, -EINVAL },
		{ { PROXY_SOCKS5, "u", NULL }, "h", 22, -EINVAL },
		{ { PROXY_SOCKS5, "u", "" }, "h", 22, -EINVAL },
		{ { PROXY_SOCKS5, NAME_255 "n", "p" }, "h", 22, -EINVAL },
		{ { PROXY_SOCKS5, "u", NAME_255 "n" }, "h", 22, -EINVAL },
		{ { PROXY_HTTP, "u:v", "p" }, "h", 22, -EINVAL },
		{ { PROXY_HTTP, "u", "p\n" }, "h", 22, -EINVAL },
		{ { PROXY_HTTP, "u\1", "p" }, "h", 22, -EINVAL },

		/* These can be sent, up to their full length. */
		{ { PROXY_HTTP, NULL, NULL }, "un_der-score.", 22, 0 },
		{ { PROXY_HTTP, NULL, NULL }, "::ffff:1.2.3.4", 22, 0 },
		{ { PROXY_HTTP, "u", "" }, "h", 65535, 0 },
		{ { PROXY_HTTP, NAME_255, NAME_255 }, NAME_255, 65535, 0 },
		{ { PROXY_SOCKS5, NAME_255, NAME_255 }, NAME_255, 1, 0 },
		{ { PROXY_SOCKS4, NAME_255, NULL }, NAME_255, 1, 0 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct transport *us, *proxy, *t;
		int err;

		CHECK_EQ(transport_memory_pair(&us, &proxy, NULL), 0);
		err = transport_proxy_new(&t, us, &cases[i].o, cases[i].host,
					  cases[i].port);
		if (!err)
			err = transport_connect(t);

		if (err != cases[i].err) {
			fprintf(stderr, "%zu: %d\n", i, err);
			CHECK(!"unfit");
		}

		/* Refused in words, and with nothing sent. */
		CHECK(!t || !err == !transport_why(t)[0]);
		CHECK(!t || !err || transport_state(us) == TRANSPORT_NEW);
		transport_close(t);
		transport_close(proxy);
	}
}

/* The words for a host that no proxy can be sent. */
TEST(unfit_words)
{
	static const struct proxy_opts o = { .kind = PROXY_HTTP };
	static const struct {
		const char *host, *why;
	} cases[] = {
		{ "fe80::1%eth0", "only without a zone" },
		{ "a:b", "not a host name" },
		{ "a%41", "not a host name" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct transport *us, *proxy, *t;

		CHECK_EQ(transport_memory_pair(&us, &proxy, NULL), 0);
		CHECK_EQ(transport_proxy_new(&t, us, &o, cases[i].host, 22), 0);
		CHECK_EQ(transport_connect(t), -EINVAL);
		CHECK(strstr(transport_why(t), cases[i].why));
		transport_close(t);
		transport_close(proxy);
	}
}

/* A proxy that is not there: it is named, not the host. */
TEST(no_proxy)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), err;
	struct sockaddr_in a = { .sin_family = AF_INET };
	socklen_t len = sizeof(a);
	struct transport *us, *t;
	char port[16];

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK_EQ(bind(fd, (struct sockaddr *)&a, len), 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&a, &len), 0);
	snprintf(port, sizeof(port), "%u", ntohs(a.sin_port));
	CHECK_EQ(transport_tcp_new(&us, "127.0.0.1", port, 0), 0);
	CHECK_EQ(transport_proxy_new(&t, us, &socks5, "h", 22), 0);
	CHECK(strstr(transport_desc(t), "h port 22 through 127.0.0.1 port "));
	err = transport_connect(t);
	while (!err && transport_state(t) == TRANSPORT_CONNECTING)
		err = transport_wait(t, true, NULL, 0, 5000);

	CHECK_EQ(err, -ECONNREFUSED);
	CHECK(strstr(transport_why(t), "proxy 127.0.0.1 port "));
	CHECK(strstr(transport_why(t), ": Connection refused"));
	transport_close(t);
	close(fd);

	/* The words of the way there are kept. */
	CHECK_EQ(transport_tcp_new(&us, "127.0.0.1", "no-such-service-x", 0),
		 0);
	CHECK_EQ(transport_proxy_new(&t, us, &socks5, "h", 22), 0);
	CHECK_EQ(transport_connect(t), -EHOSTUNREACH);
	CHECK(strstr(transport_why(t), "proxy 127.0.0.1 port no-such-service-x"
		     ": "));
	CHECK(strstr(transport_why(t), gai_strerror(EAI_SERVICE)));
	transport_close(t);
}

/* A way to the proxy that takes a byte when it may, and then breaks. */
struct slow {
	struct transport t;
	bool may_write, wanted;
	size_t written;
	const char *say;
	int err;
};

static int slow_connect(struct transport *t)
{
	t->state = TRANSPORT_OPEN;

	return 0;
}

static ssize_t slow_read(struct transport *t, void *buf, size_t len)
{
	struct slow *s = (struct slow *)t;
	size_t n = strlen(s->say);

	if (!n)
		return -EAGAIN;

	n = n < len ? n : len;
	memcpy(buf, s->say, n);
	s->say += n;

	return n;
}

static ssize_t slow_write(struct transport *t, const void *buf, size_t len)
{
	struct slow *s = (struct slow *)t;

	if (!s->may_write)
		return -EAGAIN;

	s->may_write = false;
	s->written++;

	return 1;
}

static int slow_pollfds(struct transport *t, bool want_write,
			struct pollfd *fds, size_t max)
{
	((struct slow *)t)->wanted = want_write;

	return 0;
}

static int slow_timeout(const struct transport *t)
{
	return SLOW_MS;
}

static int slow_process(struct transport *t, const struct pollfd *fds,
			size_t n)
{
	return ((struct slow *)t)->err;
}

static void slow_close(struct transport *t)
{
	((struct slow *)t)->written = 0;
}

/*
 * A request that goes in pieces is waited for, and what happens to the
 * connection once it is open is not the proxy's doing.
 */
TEST(slow_proxy)
{
	static const char request[] = "CONNECT h:22 HTTP/1.1\r\n"
				      "Host: h:22\r\n" USER_AGENT "\r\n";
	static const struct transport_ops ops = {
		.connect = slow_connect, .read = slow_read,
		.write = slow_write, .pollfds = slow_pollfds,
		.timeout = slow_timeout, .process = slow_process,
		.close = slow_close,
	};
	struct slow s = { .t = { .ops = &ops }, .say = "" };
	struct transport *t;

	CHECK_EQ(transport_proxy_new(&t, &s.t, &http, "h", 22), 0);
	CHECK_EQ(transport_connect(t), 0);

	for (size_t i = 0; i < strlen(request); i++) {
		CHECK_EQ(s.written, i);
		CHECK_EQ(transport_pollfds(t, false, NULL, 0), 0);
		CHECK(s.wanted);
		s.may_write = true;
		CHECK_EQ(transport_process(t, NULL, 0), 0);
	}

	/* All of it has gone: now only the answer is waited for. */
	CHECK_EQ(s.written, strlen(request));
	CHECK_EQ(transport_timeout(t), SLOW_MS);
	CHECK_EQ(transport_pollfds(t, true, NULL, 0), 0);
	CHECK(!s.wanted);
	CHECK_EQ(transport_state(t), TRANSPORT_CONNECTING);
	s.say = "HTTP/1.1 200\r\n\r\n";
	CHECK_EQ(transport_process(t, NULL, 0), 0);
	CHECK_EQ(transport_state(t), TRANSPORT_OPEN);
	CHECK_EQ(transport_pollfds(t, true, NULL, 0), 0);
	CHECK(s.wanted);
	s.err = -ECONNRESET;
	CHECK_EQ(transport_process(t, NULL, 0), -ECONNRESET);
	CHECK(!transport_why(t)[0]);
	transport_close(t);
	CHECK_EQ(s.written, 0);
}

int main(void)
{
	RUN(connects);
	RUN(refusals);
	RUN(endless);
	RUN(unfit);
	RUN(unfit_words);
	RUN(no_proxy);
	RUN(slow_proxy);

	return test_result();
}
