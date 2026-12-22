// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "internal.h"

#define MS_PER_SEC	1000
#define NS_PER_MS	1000000
/* A numeric IPv6 address with its scope fits. */
#define ADDR_MAX	64

struct tcp_transport {
	struct transport t;
	struct fdio io;
	char *host, *port;
	struct tcp_opts opts;
	int tos;		/* what packets are marked with; -1 for none */
	struct tcp_addr *addrs;	/* to try, in order */
	size_t naddrs, next;
	uint64_t deadline;	/* of this attempt, 0 for none */
	int err;		/* of the last failed attempt */
};

static struct tcp_transport *to_tcp(const struct transport *t)
{
	return (struct tcp_transport *)t;
}

/* A clock that fails reads as 0, so no deadline passes. */
static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * MS_PER_SEC + ts.tv_nsec / NS_PER_MS;
}

static void tcp_drop_socket(struct tcp_transport *tt)
{
	if (tt->io.in >= 0)
		close(tt->io.in);

	tt->io.in = -1;
	tt->io.out = -1;
}

/* Mark what the socket sends. An address family has its own option. */
static void tcp_mark(const struct tcp_transport *tt)
{
	int fd = tt->io.in, family;
	socklen_t len;

	len = sizeof(family);
	if (fd < 0 || tt->tos < 0 ||
	    getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &family, &len))
		return;

	if (family == AF_INET6)
		setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tt->tos,
			   sizeof(tt->tos));
	else
		setsockopt(fd, IPPROTO_IP, IP_TOS, &tt->tos, sizeof(tt->tos));
}

static void tcp_set_tos(struct transport *t, int tos)
{
	to_tcp(t)->tos = tos;
	tcp_mark(to_tcp(t));
}

/* Name the host, and the address being tried, for messages. */
static void tcp_describe(struct tcp_transport *tt, const struct tcp_addr *a)
{
	const char *from = tt->opts.bind_address ? tt->opts.bind_address :
						   tt->opts.bind_interface;
	char addr[ADDR_MAX];

	if (a && !getnameinfo((const struct sockaddr *)&a->addr, a->len, addr,
			      sizeof(addr), NULL, 0, NI_NUMERICHOST))
		snprintf(tt->t.desc, sizeof(tt->t.desc), "%s port %s (%s)%s%s",
			 tt->host, tt->port, addr, from ? " from " : "",
			 from ? from : "");
	else
		snprintf(tt->t.desc, sizeof(tt->t.desc), "%s port %s",
			 tt->host, tt->port);
}

static int tcp_opened(struct tcp_transport *tt)
{
	int fd = tt->io.in, one = 1, err;

	/* SSH packets are small and interactive. */
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0)
		return -errno;

	/* At the system's pace: as RFC 1122 has it, after two idle hours. */
	if (tt->opts.keepalive &&
	    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) < 0)
		return -errno;

	err = fdio_init(&tt->io, fd, fd);
	if (err)
		return err;

	tt->t.state = TRANSPORT_OPEN;

	return 0;
}

/* Start on the next address; the error of the last one if none is left. */
static int tcp_try_next(struct tcp_transport *tt)
{
	while (tt->next < tt->naddrs) {
		const struct tcp_addr *a = &tt->addrs[tt->next++];
		const struct sockaddr *sa;
		int fd, err;

		sa = (const struct sockaddr *)&a->addr;

		tcp_describe(tt, a);
		fd = socket(sa->sa_family,
			    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0) {
			tt->err = -errno;
			continue;
		}

		tt->io.in = fd;
		tt->io.out = fd;
		tcp_mark(tt);

		err = tcp_bind_source(fd, sa->sa_family, &tt->opts);
		if (err) {
			tt->err = err;
			tcp_drop_socket(tt);
			continue;
		}

		if (!connect(fd, sa, a->len))
			return tcp_opened(tt);

		if (errno == EINPROGRESS) {
			tt->t.state = TRANSPORT_CONNECTING;
			tt->deadline = tt->opts.timeout_ms > 0 ?
				       now_ms() + tt->opts.timeout_ms : 0;
			return 0;
		}

		tt->err = -errno;
		tcp_drop_socket(tt);
	}

	return tt->err ? tt->err : -EHOSTUNREACH;
}

static int gai_errno(int ret)
{
	switch (ret) {
	case EAI_MEMORY:
		return -ENOMEM;
	case EAI_SYSTEM:
		return -errno;
	case EAI_AGAIN:
		return -EAGAIN;
	default:
		return -ENOENT;
	}
}

/* Keep the addresses @ai lists, in its order. */
static int tcp_take_addrs(struct tcp_transport *tt, const struct addrinfo *ai)
{
	size_t n = 0;

	for (const struct addrinfo *p = ai; p; p = p->ai_next)
		n++;

	tt->addrs = calloc(n, sizeof(*tt->addrs));
	if (!tt->addrs)
		return -ENOMEM;

	for (const struct addrinfo *p = ai; p; p = p->ai_next) {
		if (p->ai_addrlen > sizeof(tt->addrs[0].addr))
			continue;

		memcpy(&tt->addrs[tt->naddrs].addr, p->ai_addr, p->ai_addrlen);
		tt->addrs[tt->naddrs++].len = p->ai_addrlen;
	}

	return 0;
}

/* Name resolution blocks; nothing after it does. */
static int tcp_connect(struct transport *t)
{
	struct tcp_transport *tt = to_tcp(t);
	const struct addrinfo hints = {
		.ai_family = tt->opts.family,
		.ai_socktype = SOCK_STREAM,
	};
	struct addrinfo *ai;
	int ret, err;

	if (!tt->addrs) {
		ret = getaddrinfo(tt->host, tt->port, &hints, &ai);
		if (ret) {
			err = gai_errno(ret);
			snprintf(t->desc, sizeof(t->desc), "%s port %s: %s",
				 tt->host, tt->port, gai_strerror(ret));
			return err;
		}

		ret = tcp_take_addrs(tt, ai);
		freeaddrinfo(ai);

		if (ret)
			return ret;
	}

	return tcp_try_next(tt);
}

static ssize_t tcp_read(struct transport *t, void *buf, size_t len)
{
	return fdio_read(&to_tcp(t)->io, buf, len);
}

static ssize_t tcp_write(struct transport *t, const void *buf, size_t len)
{
	return fdio_write(&to_tcp(t)->io, buf, len);
}

static int tcp_pollfds(struct transport *t, bool want_write,
		       struct pollfd *fds, size_t max)
{
	struct tcp_transport *tt = to_tcp(t);

	if (t->state == TRANSPORT_OPEN)
		return fdio_pollfds(&tt->io, want_write, fds, max);

	if (max < 1)
		return -EINVAL;

	fds[0] = (struct pollfd){ tt->io.in, POLLOUT, 0 };

	return 1;
}

static int tcp_timeout(const struct transport *t)
{
	const struct tcp_transport *tt = to_tcp(t);
	uint64_t now;

	if (t->state != TRANSPORT_CONNECTING || !tt->deadline)
		return -1;

	now = now_ms();

	return now >= tt->deadline ? 0 : (int)(tt->deadline - now);
}

/* A connect attempt has finished, or run out of time. */
static int tcp_attempt_done(struct tcp_transport *tt, int err)
{
	if (!err)
		return tcp_opened(tt);

	tt->err = err;
	tcp_drop_socket(tt);

	return tcp_try_next(tt);
}

static int tcp_process(struct transport *t, const struct pollfd *fds,
		       size_t n)
{
	struct tcp_transport *tt = to_tcp(t);
	socklen_t len = sizeof(int);
	int soerr;

	if (t->state == TRANSPORT_OPEN)
		return fdio_check(fds, n);

	if (n && fds[0].revents & (POLLOUT | POLLERR | POLLHUP)) {
		if (getsockopt(tt->io.in, SOL_SOCKET, SO_ERROR, &soerr,
			       &len) < 0)
			soerr = errno;

		return tcp_attempt_done(tt, -soerr);
	}

	if (tt->deadline && now_ms() >= tt->deadline)
		return tcp_attempt_done(tt, -ETIMEDOUT);

	return 0;
}

static void tcp_close(struct transport *t)
{
	struct tcp_transport *tt = to_tcp(t);

	tcp_drop_socket(tt);
	free(tt->addrs);
	free(tt->host);
	free(tt->port);
	free(tt);
}

static const struct transport_ops tcp_ops = {
	.connect = tcp_connect,
	.read = tcp_read,
	.write = tcp_write,
	.pollfds = tcp_pollfds,
	.timeout = tcp_timeout,
	.process = tcp_process,
	.close = tcp_close,
	.set_tos = tcp_set_tos,
};

int transport_tcp_new_addrs(struct transport **tp,
			    const struct tcp_addr *addrs, size_t n,
			    const struct tcp_opts *opts)
{
	struct tcp_transport *tt;
	int err;

	if (!n)
		return -EINVAL;

	err = transport_tcp_new(tp, "test", "0", opts);
	if (err)
		return err;

	tt = to_tcp(*tp);
	tt->addrs = calloc(n, sizeof(*addrs));
	if (!tt->addrs) {
		tcp_close(*tp);
		*tp = NULL;
		return -ENOMEM;
	}

	memcpy(tt->addrs, addrs, n * sizeof(*addrs));
	tt->naddrs = n;

	return 0;
}

int transport_tcp_new(struct transport **tp, const char *host,
		      const char *port, const struct tcp_opts *opts)
{
	struct tcp_transport *tt;

	*tp = NULL;

	if (!*host || !*port)
		return -EINVAL;

	tt = calloc(1, sizeof(*tt));
	if (!tt)
		return -ENOMEM;

	tt->t.ops = &tcp_ops;
	tt->t.state = TRANSPORT_NEW;
	tt->io.in = -1;
	tt->io.out = -1;
	tt->opts = *opts;
	tt->tos = -1;
	tt->host = strdup(host);
	tt->port = strdup(port);
	if (!tt->host || !tt->port) {
		tcp_close(&tt->t);
		return -ENOMEM;
	}

	tcp_describe(tt, NULL);
	*tp = &tt->t;

	return 0;
}
