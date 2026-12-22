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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <linux/vm_sockets.h>

#include "internal.h"

#define MS_PER_SEC	1000
#define US_PER_MS	1000
#define NS_PER_MS	1000000
/* How often to try a Unix socket that has no room for us. */
#define UNIX_RETRY_MS	50
/* How much longer than we do the kernel tries a virtual machine. */
#define VSOCK_SLACK_S	1
/* A numeric IPv6 address with its scope fits. */
#define ADDR_MAX	64

struct tcp_transport {
	struct transport t;
	struct fdio io;
	char *host, *port;	/* NULL if only the address is known */
	int timeout_ms;
	struct tcp_addr *addrs;	/* to try, in order */
	size_t naddrs, next;
	uint64_t deadline;	/* of this attempt, 0 for none */
	uint64_t retry;		/* connect() again by then; 0 for never */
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

/* Name the host, and the address being tried, for messages. */
static void tcp_describe(struct tcp_transport *tt, const struct tcp_addr *a)
{
	char addr[ADDR_MAX];

	if (!tt->host)
		return;

	if (a && !getnameinfo((const struct sockaddr *)&a->addr, a->len, addr,
			      sizeof(addr), NULL, 0, NI_NUMERICHOST))
		snprintf(tt->t.desc, sizeof(tt->t.desc), "%s port %s (%s)",
			 tt->host, tt->port, addr);
	else
		snprintf(tt->t.desc, sizeof(tt->t.desc), "%s port %s",
			 tt->host, tt->port);
}

static int tcp_opened(struct tcp_transport *tt)
{
	sa_family_t family = tt->addrs[tt->next - 1].addr.ss_family;
	int fd = tt->io.in, one = 1, err;

	/* SSH packets are small and interactive. */
	if ((family == AF_INET || family == AF_INET6) &&
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0)
		return -errno;

	err = fdio_init(&tt->io, fd, fd);
	if (err)
		return err;

	tt->t.state = TRANSPORT_OPEN;

	return 0;
}

/* The kernel gives a virtual machine two seconds unless it is told. */
static int vsock_time(int fd, int timeout_ms)
{
	const struct timeval tv = {
		.tv_sec = timeout_ms / MS_PER_SEC + VSOCK_SLACK_S,
		.tv_usec = timeout_ms % MS_PER_SEC * US_PER_MS,
	};

	return setsockopt(fd, AF_VSOCK, SO_VM_SOCKETS_CONNECT_TIMEOUT, &tv,
			  sizeof(tv)) < 0 ? -errno : 0;
}

/* Connect to the current address: 0 if that is done, or under way. */
static int tcp_start(struct tcp_transport *tt)
{
	const struct tcp_addr *a = &tt->addrs[tt->next - 1];

	if (a->addr.ss_family == AF_VSOCK && tt->timeout_ms > 0) {
		int err = vsock_time(tt->io.in, tt->timeout_ms);

		if (err)
			return err;
	}

	if (!connect(tt->io.in, (const struct sockaddr *)&a->addr, a->len))
		return tcp_opened(tt);

	/*
	 * A Unix socket whose queue is full does not take us, nor say when
	 * it would. For other sockets EAGAIN is an error like any other.
	 */
	if (errno == EAGAIN && a->addr.ss_family == AF_UNIX)
		tt->retry = now_ms() + UNIX_RETRY_MS;
	else if (errno != EINPROGRESS)
		return -errno;

	tt->t.state = TRANSPORT_CONNECTING;

	return 0;
}

/* Start on the next address; the error of the last one if none is left. */
static int tcp_try_next(struct tcp_transport *tt)
{
	while (tt->next < tt->naddrs) {
		const struct tcp_addr *a = &tt->addrs[tt->next++];
		int fd;

		tcp_describe(tt, a);
		fd = socket(a->addr.ss_family,
			    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0) {
			tt->err = -errno;
			continue;
		}

		tt->io.in = fd;
		tt->io.out = fd;
		tt->deadline = tt->timeout_ms > 0 ?
			       now_ms() + tt->timeout_ms : 0;
		tt->err = tcp_start(tt);
		if (!tt->err)
			return 0;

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
	default:
		return -EHOSTUNREACH;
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
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
	};
	struct addrinfo *ai;
	int ret;

	if (!tt->addrs) {
		ret = getaddrinfo(tt->host, tt->port, &hints, &ai);
		if (ret) {
			snprintf(t->desc, sizeof(t->desc), "%s port %s: %s",
				 tt->host, tt->port, gai_strerror(ret));
			return gai_errno(ret);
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

	/* A socket that is not connecting has nothing to tell. */
	fds[0] = (struct pollfd){ tt->retry ? -1 : tt->io.in, POLLOUT, 0 };

	return 1;
}

static int tcp_timeout(const struct transport *t)
{
	const struct tcp_transport *tt = to_tcp(t);
	uint64_t now, next = tt->deadline;

	if (tt->retry && (!next || tt->retry < next))
		next = tt->retry;

	if (t->state != TRANSPORT_CONNECTING || !next)
		return -1;

	now = now_ms();

	return now >= next ? 0 : (int)(next - now);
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
	const struct tcp_addr *a;
	int soerr, err;

	if (t->state == TRANSPORT_OPEN)
		return fdio_check(fds, n);

	a = &tt->addrs[tt->next - 1];

	if (n && fds[0].revents & (POLLOUT | POLLERR | POLLHUP)) {
		if (getsockopt(tt->io.in, SOL_SOCKET, SO_ERROR, &soerr,
			       &len) < 0)
			soerr = errno;

		/* What a virtual machine with no one at the port answers. */
		if (soerr == ECONNRESET && a->addr.ss_family == AF_VSOCK)
			soerr = ECONNREFUSED;

		return tcp_attempt_done(tt, -soerr);
	}

	if (tt->deadline && now_ms() >= tt->deadline)
		return tcp_attempt_done(tt, -ETIMEDOUT);

	if (tt->retry) {
		err = tcp_start(tt);
		if (err)
			return tcp_attempt_done(tt, err);
	}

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
};

static struct tcp_transport *tcp_alloc(int timeout_ms)
{
	struct tcp_transport *tt = calloc(1, sizeof(*tt));

	if (!tt)
		return NULL;

	tt->t.ops = &tcp_ops;
	tt->t.state = TRANSPORT_NEW;
	tt->io.in = -1;
	tt->io.out = -1;
	tt->timeout_ms = timeout_ms;

	return tt;
}

int transport_addr_new(struct transport **tp, const struct tcp_addr *addr,
		       const char *desc, int timeout_ms)
{
	struct tcp_transport *tt = tcp_alloc(timeout_ms);

	*tp = NULL;

	if (!tt)
		return -ENOMEM;

	tt->addrs = malloc(sizeof(*addr));
	if (!tt->addrs) {
		tcp_close(&tt->t);
		return -ENOMEM;
	}

	tt->addrs[0] = *addr;
	tt->naddrs = 1;
	snprintf(tt->t.desc, sizeof(tt->t.desc), "%s", desc);
	*tp = &tt->t;

	return 0;
}

int transport_tcp_new_addrs(struct transport **tp,
			    const struct tcp_addr *addrs, size_t n,
			    int timeout_ms)
{
	struct tcp_transport *tt;
	int err;

	if (!n)
		return -EINVAL;

	err = transport_tcp_new(tp, "test", "0", timeout_ms);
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
		      const char *port, int timeout_ms)
{
	struct tcp_transport *tt;

	*tp = NULL;

	if (!*host || !*port)
		return -EINVAL;

	tt = tcp_alloc(timeout_ms);
	if (!tt)
		return -ENOMEM;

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
