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
/* The most attempts at once; an address more waits for one to end. */
#define TCP_TRIES_MAX	TRANSPORT_POLLFDS_MAX
/*
 * RFC 8305 section 5: the recommended Connection Attempt Delay, and how
 * long after an attempt starts the next may at the earliest, even if it
 * has failed by then: 10 ms, and one more as now_ms() rounds down.
 */
#define TCP_DELAY_MS		250
#define TCP_MIN_DELAY_MS	(10 + 1)

/* An attempt to connect to one address. */
struct tcp_try {
	int fd;
	size_t addr;		/* its place in addrs */
};

struct tcp_transport {
	struct transport t;
	struct fdio io;		/* once it is open */
	char *host, *port;
	struct tcp_opts opts;
	int tos;		/* what packets are marked with; -1 for none */
	struct tcp_addr *addrs;	/* to try, in order */
	size_t naddrs, next;
	uint64_t last_at;	/* when the last attempt started */
	uint64_t next_at;	/* when to start on the next, if not before */
	struct tcp_try tries[TCP_TRIES_MAX];	/* under way */
	size_t ntries;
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

/* Mark what the socket sends. An address family has its own option. */
static void tcp_mark(int fd, int tos)
{
	socklen_t len;
	int family;

	len = sizeof(family);
	if (fd < 0 || tos < 0 ||
	    getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &family, &len))
		return;

	if (family == AF_INET6)
		setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos));
	else
		setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
}

static void tcp_set_tos(struct transport *t, int tos)
{
	struct tcp_transport *tt = to_tcp(t);

	tt->tos = tos;
	tcp_mark(tt->io.in, tos);

	for (size_t i = 0; i < tt->ntries; i++)
		tcp_mark(tt->tries[i].fd, tos);
}

/* Name the host, and the address @a if there is one, for messages. */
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

/* The attempt @i has failed with @err. */
static void tcp_failed(struct tcp_transport *tt, size_t i, int err)
{
	tt->err = err;
	tcp_describe(tt, &tt->addrs[tt->tries[i].addr]);
	close(tt->tries[i].fd);
	tt->tries[i] = tt->tries[--tt->ntries];

	/* No need to wait longer than one must before the next. */
	tt->next_at = tt->last_at + TCP_MIN_DELAY_MS;
}

/* The attempt @i is the first to connect: the others end. */
static int tcp_opened(struct tcp_transport *tt, size_t i)
{
	int fd = tt->tries[i].fd, one = 1, err;

	tcp_describe(tt, &tt->addrs[tt->tries[i].addr]);
	tt->io.in = fd;
	tt->io.out = fd;

	for (size_t j = 0; j < tt->ntries; j++) {
		if (j != i)
			close(tt->tries[j].fd);
	}

	tt->ntries = 0;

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

/* Start on the address @a, as attempt @i. */
static int tcp_start(struct tcp_transport *tt, size_t i, size_t a)
{
	const struct sockaddr *sa;
	int fd, err;

	sa = (const struct sockaddr *)&tt->addrs[a].addr;
	fd = socket(sa->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
		    0);
	if (fd < 0)
		return -errno;

	tcp_mark(fd, tt->tos);
	err = tcp_bind_source(fd, sa->sa_family, &tt->opts);
	if (!err) {
		if (connect(fd, sa, tt->addrs[a].len) && errno != EINPROGRESS)
			err = -errno;

		/* Not before it, or the next could come too early. */
		tt->last_at = now_ms();
	}

	if (err) {
		close(fd);
		return err;
	}

	tt->tries[i] = (struct tcp_try){ fd, a };

	return 0;
}

/*
 * Start on the next address, if it is time and there is room, or past
 * those that fail at once: 0 while an attempt is under way or to come,
 * else the error of the last one.
 */
static int tcp_try_next(struct tcp_transport *tt)
{
	while (tt->next < tt->naddrs && tt->ntries < TCP_TRIES_MAX &&
	       now_ms() >= tt->next_at) {
		size_t a = tt->next++;
		int err;

		err = tcp_start(tt, tt->ntries, a);
		if (err) {
			tt->err = err;
			tcp_describe(tt, &tt->addrs[a]);
			tt->next_at = tt->last_at + TCP_MIN_DELAY_MS;
			continue;
		}

		tt->ntries++;
		tt->next_at = tt->last_at + TCP_DELAY_MS;
	}

	return tt->ntries || tt->next < tt->naddrs ? 0 : tt->err;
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

void tcp_interleave(struct tcp_addr *a, size_t n)
{
	for (size_t i = 1; i < n; i++) {
		sa_family_t last = a[i - 1].addr.ss_family;
		struct tcp_addr next;
		size_t j = i;

		while (j < n && a[j].addr.ss_family == last)
			j++;

		if (j == n)
			break;

		next = a[j];
		memmove(&a[i + 1], &a[i], (j - i) * sizeof(*a));
		a[i] = next;
	}
}

/*
 * Name resolution blocks, here and for a BindAddress that is a name, as
 * each attempt starts; nothing else does.
 */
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

	tcp_interleave(tt->addrs, tt->naddrs);
	t->state = TRANSPORT_CONNECTING;
	tt->err = -EHOSTUNREACH;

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

	if (max < tt->ntries)
		return -EINVAL;

	for (size_t i = 0; i < tt->ntries; i++)
		fds[i] = (struct pollfd){ tt->tries[i].fd, POLLOUT, 0 };

	return tt->ntries;
}

static int tcp_timeout(const struct transport *t)
{
	const struct tcp_transport *tt = to_tcp(t);
	uint64_t now;

	if (t->state != TRANSPORT_CONNECTING || tt->next == tt->naddrs ||
	    tt->ntries == TCP_TRIES_MAX)
		return -1;

	now = now_ms();

	return now >= tt->next_at ? 0 : (int)(tt->next_at - now);
}

/* The attempt on the descriptor @fd has ended, well or not. */
static int tcp_try_ended(struct tcp_transport *tt, int fd)
{
	socklen_t len = sizeof(int);
	int soerr;

	for (size_t i = 0; i < tt->ntries; i++) {
		if (tt->tries[i].fd != fd)
			continue;

		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) < 0)
			soerr = errno;

		if (!soerr)
			return tcp_opened(tt, i);

		tcp_failed(tt, i, -soerr);
		break;
	}

	return 0;
}

static int tcp_process(struct transport *t, const struct pollfd *fds,
		       size_t n)
{
	struct tcp_transport *tt = to_tcp(t);
	int err;

	if (t->state == TRANSPORT_OPEN)
		return fdio_check(fds, n);

	for (size_t i = 0; i < n; i++) {
		if (!(fds[i].revents & (POLLOUT | POLLERR | POLLHUP)))
			continue;

		err = tcp_try_ended(tt, fds[i].fd);
		if (err || t->state == TRANSPORT_OPEN)
			return err;
	}

	return tcp_try_next(tt);
}

static void tcp_close(struct transport *t)
{
	struct tcp_transport *tt = to_tcp(t);

	if (tt->io.in >= 0)
		close(tt->io.in);

	for (size_t i = 0; i < tt->ntries; i++)
		close(tt->tries[i].fd);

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
