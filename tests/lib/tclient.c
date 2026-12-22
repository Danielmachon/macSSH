// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>
#include <time.h>

#include "tclient.h"

static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int host_key_cb(void *arg, const uint8_t *pub, size_t len)
{
	struct tclient *c = arg;

	c->host_key_calls++;

	if (len == sizeof(c->host_pub))
		memcpy(c->host_pub, pub, len);

	return c->host_key_ret;
}

int tclient_start(struct tclient *c, const char *command, bool kex)
{
	int err;

	memset(c, 0, sizeof(*c));
	version_init(&c->v);
	packet_init(&c->p);
	kex_setup(&c->k, &c->p, &c->v, host_key_cb, c);
	err = version_put(&c->v, &c->p.out);
	if (!err && kex)
		err = kex_start(&c->k);

	if (!err)
		err = transport_command_new(&c->t, command);

	if (!err)
		err = transport_connect(c->t);

	if (!err && transport_state(c->t) != TRANSPORT_OPEN)
		err = -ENOTCONN;

	return err;
}

void tclient_stop(struct tclient *c)
{
	transport_close(c->t);
	c->t = NULL;
	kex_free(&c->k);
	packet_free(&c->p);
}

int tclient_send(struct tclient *c, const void *payload, size_t len)
{
	return packet_send(&c->p, payload, len);
}

/* Hand what waits to be sent to the transport. */
static int write_out(struct tclient *c)
{
	const uint8_t *data;
	size_t len;
	ssize_t n;

	packet_out(&c->p, &data, &len);
	if (!len)
		return 0;

	n = transport_write(c->t, data, len);
	if (n == -EAGAIN)
		return 0;

	if (n < 0)
		return n;

	return packet_out_done(&c->p, n);
}

/* Feed what the transport has: -EAGAIN if nothing, -ECONNRESET at end. */
static int read_in(struct tclient *c)
{
	size_t len, used = 0;
	uint8_t data[16384];
	ssize_t n;
	int err;

	len = sizeof(data);
	if (c->v.done && len > packet_room(&c->p))
		len = packet_room(&c->p);

	n = transport_read(c->t, data, len);
	if (n == 0)
		return -ECONNRESET;

	if (n < 0)
		return n;

	if (!c->v.done) {
		err = version_feed(&c->v, data, n, &used);
		if (err != -EAGAIN && err)
			return err;
	}

	if (used < (size_t)n)
		return packet_feed(&c->p, data + used, n - used);

	return 0;
}

/*
 * Run until a message for the caller is in, with @payload, or until
 * @n exchanges are done, without.
 */
static int run(struct tclient *c, const uint8_t **payload, size_t *len,
	       unsigned int n, int timeout_ms)
{
	uint64_t deadline = now_ms() + timeout_ms;
	const uint8_t *pl, *data;
	size_t pl_len, out_len;
	int err = 0;

	for (;;) {
		while (c->v.done &&
		       (err = packet_next(&c->p, &pl, &pl_len)) == 0) {
			err = kex_recv(&c->k, pl, pl_len);
			if (err == KEX_PASS && !payload)
				return -EPROTO;

			if (err == KEX_PASS) {
				*payload = pl;
				*len = pl_len;
				return write_out(c);
			}

			if (err)
				return err;
		}

		if (c->v.done && err != -EAGAIN)
			return err;

		if (!payload && c->k.done >= n)
			return write_out(c);

		err = write_out(c);
		if (err)
			return err;

		err = read_in(c);
		if (!err)
			continue;

		if (err != -EAGAIN)
			return err;

		if (now_ms() >= deadline)
			return -ETIMEDOUT;

		packet_out(&c->p, &data, &out_len);
		err = transport_wait(c->t, out_len, NULL, 0,
				     deadline - now_ms());
		if (err)
			return err;
	}
}

int tclient_next(struct tclient *c, const uint8_t **payload, size_t *len,
		 int timeout_ms)
{
	return run(c, payload, len, 0, timeout_ms);
}

int tclient_keyed(struct tclient *c, unsigned int n, int timeout_ms)
{
	return run(c, NULL, NULL, n, timeout_ms);
}
