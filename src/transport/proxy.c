// SPDX-License-Identifier: GPL-3.0-or-later

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport/proxy.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/mem.h"
#include "util/socks.h"

/* RFC 1929: its own version number, and the answer that all is well. */
#define SOCKS5_LOGIN_VERSION	1
#define SOCKS5_LOGIN_OK		0
/* Parts of the answers of a fixed length. */
#define SOCKS4_REPLY_LEN	8
#define SOCKS5_METHOD_LEN	2
#define SOCKS5_LOGIN_LEN	2
#define SOCKS5_REPLY_LEN	4
#define SOCKS_PORT_LEN		2
/* An address for 4A that says that a name follows: 0.0.0.1. */
#define SOCKS4A_MARK		1

#define HTTP_VERSION		"HTTP/1."
#define HTTP_USER_AGENT		"User-Agent: macSSH/" MACSSH_VERSION "\r\n"
/*
 * What a host's name can have beside letters and digits (RFC 3986
 * section 3.2.2), but for %, which would start an escape.
 */
#define HOST_ALSO		"-._~!$&'()*+,;="
/* The digits of a status, and the kinds of status. */
#define HTTP_STATUS_LEN		3
#define HTTP_CONTINUE		100
#define HTTP_OK			200
#define HTTP_REDIRECT		300
#define HTTP_LOGIN		407
#define DECIMAL			10

#define PORT_MAX		65535
#define PORT_SHIFT		8
#define PORT_MASK		0xff
#define ASCII_DEL		0x7f
/* "[HOST]:PORT" and a NUL. */
#define AUTHORITY_SIZE		(PROXY_HOST_MAX + sizeof("[]:65535"))
/* "USER:PASSWORD" and a NUL. */
#define LOGIN_SIZE		(2 * PROXY_LOGIN_MAX + sizeof(":"))
/* What we ever send at once: a request with a login in base64. */
#define OUT_MAX			4096
/* The longest part of a SOCKS answer, and the most kept of a header. */
#define IN_MAX			512

struct proxy_transport {
	struct transport t;
	struct transport *via;	/* the connection to the proxy */
	enum proxy_kind kind;
	char *user, *password;
	char *host;
	unsigned int port;
	struct buf out;		/* what is still to be sent to the proxy */
	/* The part of the proxy's answer being read, and what takes it. */
	uint8_t in[IN_MAX];
	size_t got, want;
	int (*take)(struct proxy_transport *p);
	/* HTTP: the status, 0 until its line has come, and all bytes. */
	int status;
	size_t headers;
};

static struct proxy_transport *to_proxy(const struct transport *t)
{
	return (struct proxy_transport *)t;
}

/* Take the next @want bytes with @take, once they have come. */
static int expect(struct proxy_transport *p, size_t want,
		  int (*take)(struct proxy_transport *p))
{
	p->got = 0;
	p->want = want;
	p->take = take;

	return 0;
}

/* The proxy at the other end does not speak what we do. */
static int not_a_proxy(struct proxy_transport *p)
{
	snprintf(p->t.why, sizeof(p->t.why), "%s is not a proxy of that kind",
		 transport_desc(p->via));

	return -EPROTO;
}

static int refused(struct proxy_transport *p, const char *why)
{
	snprintf(p->t.why, sizeof(p->t.why),
		 "the proxy did not connect us: %s", why);

	return -ECONNREFUSED;
}

static int login_refused(struct proxy_transport *p)
{
	snprintf(p->t.why, sizeof(p->t.why), p->user ?
		 "the proxy did not take the user name and password" :
		 "the proxy asks for a user name and password");

	return -EACCES;
}

static int put_text(struct buf *b, const char *s)
{
	return buf_put_bytes(b, s, strlen(s));
}

/* @s after its length in one byte. */
static int put_short(struct buf *b, const char *s)
{
	return buf_put_u8(b, strlen(s)) || put_text(b, s) ? -ENOMEM : 0;
}

static int put_port(struct buf *b, unsigned int port)
{
	return buf_put_u8(b, port >> PORT_SHIFT) ||
	       buf_put_u8(b, port & PORT_MASK) ? -ENOMEM : 0;
}

static int opened(struct proxy_transport *p)
{
	p->t.state = TRANSPORT_OPEN;

	return 0;
}

static int socks4_reply(struct proxy_transport *p)
{
	if (p->in[0] != SOCKS4_REPLY_VERSION)
		return not_a_proxy(p);

	/* The other codes are about identd, which nobody runs. */
	if (p->in[1] != SOCKS4_GRANTED)
		return refused(p, "refused or failed");

	return opened(p);
}

static int socks4_request(struct proxy_transport *p)
{
	static const uint8_t named[SOCKS_IPV4_LEN] = { 0, 0, 0, SOCKS4A_MARK };
	uint8_t addr[SOCKS_IPV4_LEN];
	struct buf *b = &p->out;
	bool number;

	/* A number that looks like the mark of a name is sent as a name. */
	number = inet_pton(AF_INET, p->host, addr) == 1 &&
		 (memcmp(addr, named, SOCKS_IPV4_LEN - 1) ||
		  !addr[SOCKS_IPV4_LEN - 1]);

	if (strchr(p->host, ':')) {
		snprintf(p->t.why, sizeof(p->t.why),
			 "SOCKS 4 has no IPv6 addresses");
		return -EAFNOSUPPORT;
	}

	if (buf_put_u8(b, SOCKS4_VERSION) ||
	    buf_put_u8(b, SOCKS_CMD_CONNECT) || put_port(b, p->port) ||
	    buf_put_bytes(b, number ? addr : named, sizeof(addr)) ||
	    (p->user && put_text(b, p->user)) || buf_put_u8(b, 0))
		return -ENOMEM;

	if (!number && (put_text(b, p->host) || buf_put_u8(b, 0)))
		return -ENOMEM;

	return expect(p, SOCKS4_REPLY_LEN, socks4_reply);
}

static const char *socks5_error(uint8_t code)
{
	switch (code) {
	case SOCKS5_NOT_ALLOWED:
		return "not allowed by its rules";
	case SOCKS5_NET_UNREACHABLE:
		return "network unreachable";
	case SOCKS5_HOST_UNREACHABLE:
		return "host unreachable";
	case SOCKS5_REFUSED:
		return "connection refused";
	case SOCKS5_TTL_EXPIRED:
		return "TTL expired";
	case SOCKS5_CMD_UNSUPPORTED:
		return "it cannot connect";
	case SOCKS5_ATYP_UNSUPPORTED:
		return "it does not take this kind of address";
	default:
		return "it failed";
	}
}

/* The address the proxy connects from, and its port: of no use to us. */
static int socks5_bound(struct proxy_transport *p)
{
	return opened(p);
}

static int socks5_bound_name(struct proxy_transport *p)
{
	return expect(p, p->in[0] + SOCKS_PORT_LEN, socks5_bound);
}

static int socks5_reply(struct proxy_transport *p)
{
	uint8_t version, code, reserved, type;
	struct rd r;

	rd_init(&r, p->in, p->got);

	if (rd_u8(&r, &version) || rd_u8(&r, &code) || rd_u8(&r, &reserved) ||
	    rd_u8(&r, &type) || version != SOCKS5_VERSION)
		return not_a_proxy(p);

	if (code != SOCKS5_SUCCEEDED)
		return refused(p, socks5_error(code));

	switch (type) {
	case SOCKS5_ATYP_IPV4:
		return expect(p, SOCKS_IPV4_LEN + SOCKS_PORT_LEN,
			      socks5_bound);
	case SOCKS5_ATYP_IPV6:
		return expect(p, SOCKS_IPV6_LEN + SOCKS_PORT_LEN,
			      socks5_bound);
	case SOCKS5_ATYP_DOMAIN:
		return expect(p, 1, socks5_bound_name);
	default:
		return not_a_proxy(p);
	}
}

static int socks5_request(struct proxy_transport *p)
{
	uint8_t addr[SOCKS_IPV6_LEN];
	struct buf *b = &p->out;
	int err;

	if (buf_put_u8(b, SOCKS5_VERSION) ||
	    buf_put_u8(b, SOCKS_CMD_CONNECT) || buf_put_u8(b, SOCKS5_RSV))
		return -ENOMEM;

	if (inet_pton(AF_INET, p->host, addr) == 1)
		err = buf_put_u8(b, SOCKS5_ATYP_IPV4) ||
		      buf_put_bytes(b, addr, SOCKS_IPV4_LEN);
	else if (inet_pton(AF_INET6, p->host, addr) == 1)
		err = buf_put_u8(b, SOCKS5_ATYP_IPV6) ||
		      buf_put_bytes(b, addr, SOCKS_IPV6_LEN);
	else
		err = buf_put_u8(b, SOCKS5_ATYP_DOMAIN) ||
		      put_short(b, p->host);

	if (err || put_port(b, p->port))
		return -ENOMEM;

	return expect(p, SOCKS5_REPLY_LEN, socks5_reply);
}

static int socks5_login_done(struct proxy_transport *p)
{
	if (p->in[0] != SOCKS5_LOGIN_VERSION)
		return not_a_proxy(p);

	if (p->in[1] != SOCKS5_LOGIN_OK)
		return login_refused(p);

	return socks5_request(p);
}

static int socks5_method(struct proxy_transport *p)
{
	struct buf *b = &p->out;

	if (p->in[0] != SOCKS5_VERSION)
		return not_a_proxy(p);

	switch (p->in[1]) {
	case SOCKS5_AUTH_NONE:
		return socks5_request(p);
	case SOCKS5_AUTH_REFUSED:
		return login_refused(p);
	case SOCKS5_AUTH_PASSWORD:
		if (p->user)
			break;

		return not_a_proxy(p);
	default:
		return not_a_proxy(p);
	}

	if (buf_put_u8(b, SOCKS5_LOGIN_VERSION) || put_short(b, p->user) ||
	    put_short(b, p->password))
		return -ENOMEM;

	return expect(p, SOCKS5_LOGIN_LEN, socks5_login_done);
}

/* The ways to log in that we have: none, or also a password. */
static int socks5_start(struct proxy_transport *p)
{
	static const uint8_t ways[] = { SOCKS5_AUTH_NONE,
					SOCKS5_AUTH_PASSWORD };
	size_t n = p->user ? sizeof(ways) : 1;
	struct buf *b = &p->out;

	if (buf_put_u8(b, SOCKS5_VERSION) || buf_put_u8(b, n) ||
	    buf_put_bytes(b, ways, n))
		return -ENOMEM;

	return expect(p, SOCKS5_METHOD_LEN, socks5_method);
}

/* "HTTP/1.1 200 Reason", where the reason may be missing. */
static int http_status(struct proxy_transport *p, const char *line)
{
	const char *s = line + strlen(HTTP_VERSION);
	int status = 0;

	if (strncmp(line, HTTP_VERSION, strlen(HTTP_VERSION)) ||
	    !isdigit((unsigned char)*s++) || *s++ != ' ')
		return not_a_proxy(p);

	for (size_t i = 0; i < HTTP_STATUS_LEN; i++) {
		if (!isdigit((unsigned char)s[i]))
			return not_a_proxy(p);

		status = status * DECIMAL + s[i] - '0';
	}

	if ((s[HTTP_STATUS_LEN] && s[HTTP_STATUS_LEN] != ' ') ||
	    status < HTTP_CONTINUE)
		return not_a_proxy(p);

	if (status == HTTP_LOGIN)
		return login_refused(p);

	if (status >= HTTP_REDIRECT)
		return refused(p, s);

	p->status = status;

	return 0;
}

/*
 * A header line has come, or one byte more of it. They are read one at
 * a time, as what follows the empty line is the server's, not ours. Of
 * a line that is too long the end is dropped: only the status counts.
 */
static int http_byte(struct proxy_transport *p)
{
	char *line = (char *)p->in;
	size_t len = p->got;
	int err = 0;

	if (++p->headers > PROXY_HEADERS_MAX)
		return not_a_proxy(p);

	if (line[len - 1] != '\n') {
		p->got = len < IN_MAX ? len : IN_MAX - 1;
		p->want = p->got + 1;
		return 0;
	}

	line[--len] = '\0';

	if (len && line[len - 1] == '\r')
		line[--len] = '\0';

	if (!p->status)
		err = http_status(p, line);
	else if (!len && p->status >= HTTP_OK)
		return opened(p);
	else if (!len)
		p->status = 0;	/* only a word before the answer */

	if (!err)
		err = expect(p, 1, http_byte);

	return err;
}

static int http_login(struct proxy_transport *p)
{
	char login[LOGIN_SIZE], code[BASE64_SIZE(LOGIN_SIZE)];
	int n, err;

	n = snprintf(login, sizeof(login), "%s:%s", p->user, p->password);
	err = base64_encode(code, sizeof(code), login, n, true);
	if (!err && (put_text(&p->out, "Proxy-Authorization: Basic ") ||
		     put_text(&p->out, code) || put_text(&p->out, "\r\n")))
		err = -ENOMEM;

	mem_wipe(login, sizeof(login));
	mem_wipe(code, sizeof(code));

	return err;
}

static int http_start(struct proxy_transport *p)
{
	char authority[AUTHORITY_SIZE];
	struct buf *b = &p->out;
	int err;

	snprintf(authority, sizeof(authority), strchr(p->host, ':') ?
		 "[%s]:%u" : "%s:%u", p->host, p->port);

	if (put_text(b, "CONNECT ") || put_text(b, authority) ||
	    put_text(b, " HTTP/1.1\r\nHost: ") || put_text(b, authority) ||
	    put_text(b, "\r\n" HTTP_USER_AGENT))
		return -ENOMEM;

	err = p->user ? http_login(p) : 0;
	if (err || put_text(b, "\r\n"))
		return err ? err : -ENOMEM;

	return expect(p, 1, http_byte);
}

/* An IPv6 address, whose zone would mean nothing to others, or a name. */
static bool host_ok(const char *host)
{
	uint8_t addr[SOCKS_IPV6_LEN];

	if (strchr(host, ':'))
		return inet_pton(AF_INET6, host, addr) == 1;

	if (!*host || strlen(host) > PROXY_HOST_MAX)
		return false;

	for (; *host; host++) {
		if (!isalnum((unsigned char)*host) && !strchr(HOST_ALSO, *host))
			return false;
	}

	return true;
}

static int start(struct proxy_transport *p)
{
	if (!host_ok(p->host)) {
		snprintf(p->t.why, sizeof(p->t.why),
			 strchr(p->host, ':') && strchr(p->host, '%') ?
			 "a proxy takes an IPv6 address only without a zone" :
			 "not a host name that a proxy can be sent");
		return -EINVAL;
	}

	switch (p->kind) {
	case PROXY_SOCKS4:
		return socks4_request(p);
	case PROXY_SOCKS5:
		return socks5_start(p);
	case PROXY_HTTP:
		return http_start(p);
	}

	return -EINVAL;
}

/* Send what waits: -EAGAIN if not all of it can go now. */
static int send_out(struct proxy_transport *p)
{
	ssize_t n;

	while (p->out.len) {
		n = transport_write(p->via, p->out.data, p->out.len);
		if (n < 0)
			return n;

		buf_consume(&p->out, n);
	}

	return 0;
}

/* Talk to the proxy as far as it goes now. */
static int talk(struct proxy_transport *p)
{
	ssize_t n;
	int err;

	while (p->t.state == TRANSPORT_CONNECTING) {
		err = send_out(p);
		if (err)
			return err == -EAGAIN ? 0 : err;

		n = transport_read(p->via, p->in + p->got, p->want - p->got);
		if (n == -EAGAIN)
			return 0;

		if (!n)
			return -ECONNRESET;

		if (n < 0)
			return n;

		p->got += n;
		err = p->got == p->want ? p->take(p) : 0;
		if (err)
			return err;
	}

	return 0;
}

/* Go on once connected to the proxy; say so if it is what failed. */
static int go_on(struct proxy_transport *p, int err)
{
	if (!err && transport_state(p->via) == TRANSPORT_OPEN)
		err = talk(p);

	if (err && !p->t.why[0])
		snprintf(p->t.why, sizeof(p->t.why), "proxy %s: %s",
			 transport_desc(p->via), transport_why(p->via)[0] ?
			 transport_why(p->via) : strerror(-err));

	return err;
}

static int proxy_connect(struct transport *t)
{
	struct proxy_transport *p = to_proxy(t);
	int err = start(p);

	if (err)
		return err;

	t->state = TRANSPORT_CONNECTING;

	return go_on(p, transport_connect(p->via));
}

static ssize_t proxy_read(struct transport *t, void *buf, size_t len)
{
	return transport_read(to_proxy(t)->via, buf, len);
}

static ssize_t proxy_write(struct transport *t, const void *buf, size_t len)
{
	return transport_write(to_proxy(t)->via, buf, len);
}

static int proxy_pollfds(struct transport *t, bool want_write,
			 struct pollfd *fds, size_t max)
{
	struct proxy_transport *p = to_proxy(t);

	if (t->state == TRANSPORT_CONNECTING)
		want_write = p->out.len;

	return transport_pollfds(p->via, want_write, fds, max);
}

static int proxy_timeout(const struct transport *t)
{
	return transport_timeout(to_proxy(t)->via);
}

static int proxy_process(struct transport *t, const struct pollfd *fds,
			 size_t n)
{
	struct proxy_transport *p = to_proxy(t);
	int err;

	err = transport_process(p->via, fds, n);

	return t->state == TRANSPORT_CONNECTING ? go_on(p, err) : err;
}

static void free_secret(char *s)
{
	if (s)
		mem_wipe(s, strlen(s));

	free(s);
}

static void proxy_close(struct transport *t)
{
	struct proxy_transport *p = to_proxy(t);

	transport_close(p->via);
	free_secret(p->user);
	free_secret(p->password);
	free(p->host);
	buf_free(&p->out);
	free(p);
}

static const struct transport_ops proxy_ops = {
	.connect = proxy_connect,
	.read = proxy_read,
	.write = proxy_write,
	.pollfds = proxy_pollfds,
	.timeout = proxy_timeout,
	.process = proxy_process,
	.close = proxy_close,
};

/* No control character, which could end a line or a field. */
static bool plain(const char *s)
{
	for (; *s; s++) {
		if ((unsigned char)*s < ' ' || *s == ASCII_DEL)
			return false;
	}

	return true;
}

bool proxy_login_ok(const struct proxy_opts *o)
{
	if (!o->user)
		return !o->password;

	if (!plain(o->user) || !*o->user || strlen(o->user) > PROXY_LOGIN_MAX)
		return false;

	if (o->kind == PROXY_SOCKS4)
		return !o->password;

	if (!o->password || !plain(o->password) ||
	    strlen(o->password) > PROXY_LOGIN_MAX)
		return false;

	/* RFC 1929 has no empty password, RFC 7617 no colon in a name. */
	if (o->kind == PROXY_SOCKS5)
		return *o->password;

	return !strchr(o->user, ':');
}

int transport_proxy_new(struct transport **tp, struct transport *via,
			const struct proxy_opts *o, const char *host,
			unsigned int port)
{
	struct proxy_transport *p = NULL;
	int err = -EINVAL;

	*tp = NULL;

	if (!port || port > PORT_MAX || !proxy_login_ok(o))
		goto fail;

	err = -ENOMEM;
	p = calloc(1, sizeof(*p));
	if (!p)
		goto fail;

	p->t.ops = &proxy_ops;
	p->t.state = TRANSPORT_NEW;
	p->via = via;
	p->kind = o->kind;
	p->port = port;
	buf_init(&p->out, OUT_MAX);
	p->host = strdup(host);
	p->user = o->user ? strdup(o->user) : NULL;
	p->password = o->password ? strdup(o->password) : NULL;
	if (!p->host || (o->user && !p->user) ||
	    (o->password && !p->password)) {
		proxy_close(&p->t);
		return err;
	}

	snprintf(p->t.desc, sizeof(p->t.desc), "%s port %u through %s", host,
		 port, transport_desc(via));
	*tp = &p->t;

	return 0;

fail:
	transport_close(via);

	return err;
}
