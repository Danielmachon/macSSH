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
#include "util/log.h"

#define MS_PER_SEC	1000
#define NS_PER_MS	1000000
/* A numeric IPv6 address with its scope fits. */
#define ADDR_MAX	64
/* As much of a name as is shown: as long as one in the DNS can be. */
#define NAME_SHOWN	255

struct tcp_transport {
	struct transport t;
	struct fdio io;
	char *host, *port;
	int timeout_ms;
	struct tcp_addr *addrs;	/* to try, in order */
	size_t naddrs, next;
	const struct tcp_addr *failed;	/* the address to speak of, or NULL */
	int err;		/* why it failed */
	bool tried;		/* and that came from the network */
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

/* Name the host for messages, and the address @a unless NULL. */
static void tcp_describe(struct tcp_transport *tt, const struct tcp_addr *a)
{
	char addr[ADDR_MAX], *out = tt->t.desc;
	size_t n, len = sizeof(tt->t.desc);

	n = snprintf(out, len, "%.*s port %.*s", NAME_SHOWN, tt->host,
		     NAME_SHOWN, tt->port);

	if (a && !getnameinfo((const struct sockaddr *)&a->addr, a->len, addr,
			      sizeof(addr), NULL, 0, NI_NUMERICHOST))
		snprintf(out + n, len - n, " (%s)", addr);
}

/* There will be no connection to what is described, for @why. */
static void tcp_unreached(struct tcp_transport *tt, const char *why)
{
	snprintf(tt->t.why, sizeof(tt->t.why), "%s", why);
}

/*
 * The address @a failed with @err, which is why there is no connection if
 * no other one connects. What the network said, if @tried, is worth more
 * than what our system did not try, such as IPv6 on a host without.
 */
static void tcp_failed(struct tcp_transport *tt, const struct tcp_addr *a,
		       int err, bool tried)
{
	log_debug("%s: %s", tt->t.desc, strerror(-err));

	if (tt->tried && !tried)
		return;

	tt->err = err;
	tt->failed = a;
	tt->tried = tried;
}

static int tcp_opened(struct tcp_transport *tt)
{
	int fd = tt->io.in, one = 1, err;

	/* SSH packets are small and interactive. */
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0)
		return -errno;

	err = fdio_init(&tt->io, fd, fd);
	if (err)
		return err;

	tt->t.state = TRANSPORT_OPEN;

	return 0;
}

/* Start on the next address; the error to give if none is left. */
static int tcp_try_next(struct tcp_transport *tt)
{
	while (tt->next < tt->naddrs) {
		const struct tcp_addr *a = &tt->addrs[tt->next++];
		const struct sockaddr *sa;
		int fd, ret;

		sa = (const struct sockaddr *)&a->addr;

		tcp_describe(tt, a);
		fd = socket(sa->sa_family,
			    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0) {
			tcp_failed(tt, a, -errno, false);
			continue;
		}

		tt->io.in = fd;
		tt->io.out = fd;

		ret = connect(fd, sa, a->len);
		if (ret && errno != EINPROGRESS) {
			tcp_failed(tt, a, -errno, false);
			tcp_drop_socket(tt);
			continue;
		}

		/*
		 * All of the time again, and none of it for the look-up. An
		 * address that fails at once has left the clock as it was: it
		 * tells whether the one before ran out of time.
		 */
		if (tt->timeout_ms > 0)
			tt->t.deadline = now_ms() + tt->timeout_ms;

		if (!ret)
			return tcp_opened(tt);

		tt->t.state = TRANSPORT_CONNECTING;

		return 0;
	}

	if (!tt->failed)
		return -EHOSTUNREACH;

	tcp_describe(tt, tt->failed);
	tcp_unreached(tt, strerror(-tt->err));

	return tt->err;
}

static int gai_errno(int ret)
{
	switch (ret) {
	case EAI_MEMORY:
		return -ENOMEM;
	case EAI_SYSTEM:
		return errno ? -errno : -ENOENT;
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
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
	};
	struct addrinfo *ai;
	int ret, err;

	if (!tt->addrs) {
		/* Not each EAI_SYSTEM sets it: an older one is no reason. */
		errno = 0;
		ret = getaddrinfo(tt->host, tt->port, &hints, &ai);
		if (ret) {
			err = gai_errno(ret);
			tcp_unreached(tt, ret == EAI_SYSTEM && errno ?
				      strerror(errno) : gai_strerror(ret));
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
	uint64_t now;

	if (t->state != TRANSPORT_CONNECTING || !t->deadline)
		return -1;

	now = now_ms();

	return now >= t->deadline ? 0 : (int)(t->deadline - now);
}

/* A connect attempt has finished, or run out of time. */
static int tcp_attempt_done(struct tcp_transport *tt, int err)
{
	if (!err)
		return tcp_opened(tt);

	tcp_failed(tt, &tt->addrs[tt->next - 1], err, true);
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

	if (t->deadline && now_ms() >= t->deadline)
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
};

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

	tt = calloc(1, sizeof(*tt));
	if (!tt)
		return -ENOMEM;

	tt->t.ops = &tcp_ops;
	tt->t.state = TRANSPORT_NEW;
	tt->io.in = -1;
	tt->io.out = -1;
	tt->timeout_ms = timeout_ms;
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
