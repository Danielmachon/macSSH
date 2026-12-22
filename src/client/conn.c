// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "client/conn.h"
#include "client/hostkey.h"
#include "client/prompt.h"
#include "client/proxyurl.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

/* How long closing waits for our DISCONNECT to go out. */
#define CONN_CLOSE_MS	1000
#define MS_PER_SEC	1000
#define NS_PER_MS	1000000
/* What a keepalive asks for, as OpenSSH's do. */
#define CONN_KEEPALIVE	"keepalive@openssh.com"
/* To servers whose software is called this, as OpenSSH's compat.c. */
#define CONN_NO_MORE_SESSIONS	"no-more-sessions@openssh.com"
#define OPENSSH			"OpenSSH"
/* A message number, a name of at most that many bytes and a boolean. */
#define CONN_BARE_REQUEST_MAX	(1 + BUF_U32_LEN + SSH_NAME_MAX + 1)
/* Bytes taken from the transport at a time. */
#define CONN_READ_MAX	16384
/* Our DISCONNECT: message number, reason and two empty strings. */
#define CONN_BYE_MAX	(1 + 3 * sizeof(uint32_t))
/* For stderr and the terminal. */
#define OTHER_TYPE_FMT	"%s is known with a %s key in %s:%lu, which macSSH " \
			"cannot check this key against"

static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * MS_PER_SEC + ts.tv_nsec / NS_PER_MS;
}

static void set_deadline(struct conn *c)
{
	int secs = c->cfg->connect_timeout;

	c->deadline = secs > 0 ? now_ms() + (uint64_t)secs * MS_PER_SEC : 0;
}

static int look_up(struct conn *c, const uint8_t *pub)
{
	/* The user's files, then the system's. */
	const struct config_files *lists[] = {
		&c->cfg->user_known_hosts, &c->cfg->global_known_hosts,
	};

	kh_result_init(&c->kh);

	for (size_t i = 0; i < ARRAY_SIZE(lists); i++) {
		const struct config_files *f = lists[i];

		for (size_t j = 0; j < f->n; j++) {
			int err = kh_check_file(f->path[j], c->name, pub,
						&c->kh);

			/* Without every file, a changed key could pass. */
			if (err) {
				log_err("cannot read %s: %s", f->path[j],
					strerror(-err));
				return err;
			}
		}
	}

	return 0;
}

static int refuse(struct conn *c)
{
	c->key = CONN_KEY_REFUSED;

	return -EPERM;
}

static int say_changed(struct conn *c, const char *fp)
{
	char known[HOSTKEY_FP_SIZE];
	int err;

	err = hostkey_fingerprint(c->kh.known, known);
	if (err)
		return err;

	log_err("%s: the host key has changed: the server offers %s, but "
		"%s:%lu has %s", c->name, fp, c->kh.at.file, c->kh.at.line,
		known);
	log_err("someone may be intercepting the connection, or the "
		"server's key was replaced; if %s is right, remove line %lu "
		"of %s and connect again", fp, c->kh.at.line, c->kh.at.file);

	return refuse(c);
}

static int say_revoked(struct conn *c, const char *fp)
{
	log_err("%s: the host key %s is revoked in %s:%lu", c->name, fp,
		c->kh.at.file, c->kh.at.line);

	return refuse(c);
}

static void say_other_type(const struct conn *c)
{
	log_err(OTHER_TYPE_FMT, c->name, c->kh.other_type, c->kh.other_at.file,
		c->kh.other_at.line);
}

/* Add the key to the user's first file; if that fails, still take it. */
static int add_key(struct conn *c, const char *fp)
{
	const struct config_files *f = &c->cfg->user_known_hosts;
	int err;

	err = kh_add(f->path[0], c->name, c->host_pub,
		     c->cfg->hash_known_hosts, c->opts.ssh_dir);
	if (err) {
		log_warn("cannot add %s (%s) to %s: %s; taken for this "
			 "connection only", c->name, fp, f->path[0],
			 strerror(-err));
		c->key = CONN_KEY_UNSAVED;
		return 0;
	}

	c->key = CONN_KEY_ADDED;

	return 0;
}

static int ask_host_key(struct conn *c, const char *fp, bool again);

/*
 * The answer about the host key, for the key exchange: any but a yes, a
 * no or the end of input asks again.
 */
static int host_key_answered(void *arg, int err, const char *answer,
			     size_t len)
{
	enum prompt_verdict verdict = PROMPT_AGAIN;
	char fp[HOSTKEY_FP_SIZE];
	struct conn *c = arg;

	/* The time the person took is not the server's. */
	set_deadline(c);

	if (err == -ENODATA)
		verdict = PROMPT_NO;

	if (err == -ENODATA || err == -EMSGSIZE)
		err = 0;
	else if (!err)
		err = hostkey_fingerprint(c->host_pub, fp);

	if (!err && answer)
		verdict = prompt_host_key(answer, fp);

	if (!err && verdict == PROMPT_AGAIN) {
		err = ask_host_key(c, fp, true);
		if (!err)
			return 0;
	}

	if (err) {
		log_err("%s: cannot ask on %s: %s", c->name, c->opts.tty,
			strerror(-err));
		c->key = CONN_KEY_REFUSED;
	} else if (verdict == PROMPT_YES) {
		err = add_key(c, fp);
	} else {
		log_err("%s: the host key %s was not taken", c->name, fp);
		err = refuse(c);
	}

	return kex_host_key_verdict(&c->k, err);
}

/* Ask about the new host key: 0, or -ENXIO if there is no terminal. */
static int ask_host_key(struct conn *c, const char *fp, bool again)
{
	struct prompt_question q = { .echo = true };
	char text[PROMPT_TEXT_MAX] = "";
	int err;

	if (again) {
		q.text = PROMPT_HOST_KEY_AGAIN;
		return conn_ask(c, &q, host_key_answered, c);
	}

	err = prompt_line(text, sizeof(text), "The authenticity of host '%s' "
			  "cannot be established.", c->name);
	if (!err)
		err = prompt_line(text, sizeof(text),
				  "Its %s key fingerprint is %s.",
				  KEX_HOST_KEY_ALG, fp);

	if (!err && c->kh.other)
		err = prompt_line(text, sizeof(text), OTHER_TYPE_FMT ".",
				  c->name, c->kh.other_type,
				  c->kh.other_at.file, c->kh.other_at.line);

	if (err)
		return err;

	if (strlen(text) + sizeof(PROMPT_HOST_KEY) > sizeof(text))
		return -ENOSPC;

	strcat(text, PROMPT_HOST_KEY);
	q.text = text;

	return conn_ask(c, &q, host_key_answered, c);
}

static int new_host(struct conn *c, const char *fp)
{
	int err;

	if (c->opts.probe) {
		c->key = CONN_KEY_PROBED;
		return 0;
	}

	if (c->cfg->strict == CONFIG_STRICT_YES) {
		if (c->kh.other)
			say_other_type(c);

		log_err("%s: the host key %s is not known, and "
			"StrictHostKeyChecking yes refuses unknown hosts",
			c->name, fp);
		return refuse(c);
	}

	/* A key that cannot be remembered would be taken every time. */
	if (!c->cfg->user_known_hosts.n) {
		log_err("%s: UserKnownHostsFile is none, so the new key %s "
			"cannot be remembered, and it is not taken", c->name,
			fp);
		return refuse(c);
	}

	/* Only a person who was asked may take it over another type. */
	if (c->cfg->strict == CONFIG_STRICT_ACCEPT_NEW && c->kh.other) {
		say_other_type(c);
		log_err("%s: StrictHostKeyChecking accept-new does not take "
			"its new key %s without asking", c->name, fp);
		return refuse(c);
	}

	if (c->cfg->strict == CONFIG_STRICT_ACCEPT_NEW)
		return add_key(c, fp);

	err = ask_host_key(c, fp, false);
	if (!err)
		return KEX_HOST_KEY_ASKED;

	if (err != -ENXIO) {
		log_err("%s: cannot ask on %s: %s", c->name, c->opts.tty,
			strerror(-err));
		c->key = CONN_KEY_REFUSED;
		return err;
	}

	if (c->kh.other)
		say_other_type(c);

	log_err("%s: the host key %s is not known and there is no terminal "
		"to ask on; macssh --probe %s shows the line to add to "
		"known_hosts once the key is checked", c->name, fp,
		c->cfg->host_name);

	return refuse(c);
}

/* The host key callback: the key has signed the exchange hash. */
static int check_host_key(void *arg, const uint8_t *pub, size_t len)
{
	char fp[HOSTKEY_FP_SIZE];
	struct conn *c = arg;
	int err;

	if (len != sizeof(c->host_pub))
		return -EINVAL;

	memcpy(c->host_pub, pub, len);
	err = hostkey_fingerprint(pub, fp);
	if (!err)
		err = look_up(c, pub);

	if (err) {
		c->key = CONN_KEY_REFUSED;
		return err;
	}

	switch (c->kh.status) {
	case KH_KNOWN:
		c->key = CONN_KEY_KNOWN;
		break;
	case KH_REVOKED_KEY:
		err = say_revoked(c, fp);
		break;
	case KH_CHANGED:
		err = say_changed(c, fp);
		break;
	case KH_NEW:
		err = new_host(c, fp);
		break;
	}

	return err;
}

/* A transport to the host through the proxy its ProxyURL names. */
static int proxy_transport(struct conn *c)
{
	const struct config *cfg = c->cfg;
	char port[CONFIG_PORT_SIZE];
	struct transport *via;
	struct proxyurl u;
	const char *why;
	int err;

	err = proxyurl_parse(&u, cfg->proxy_url, &why);
	if (!err) {
		snprintf(port, sizeof(port), "%u", u.port);
		err = transport_tcp_new(&via, u.host, port,
					cfg->connect_timeout * MS_PER_SEC);
	}

	if (!err)
		err = transport_proxy_new(&c->t, via, &u.proxy, cfg->host_name,
					  cfg->port);

	proxyurl_free(&u);

	return err;
}

static int start_transport(struct conn *c)
{
	const struct config *cfg = c->cfg;
	char port[CONFIG_PORT_SIZE];
	int err;

	if (c->t) {
		err = 0;
	} else if (cfg->proxy_command) {
		err = transport_command_new(&c->t, cfg->proxy_command);
	} else if (cfg->proxy_url) {
		err = proxy_transport(c);
	} else {
		snprintf(port, sizeof(port), "%u", cfg->port);
		err = transport_tcp_new(&c->t, cfg->host_name, port,
					cfg->connect_timeout * MS_PER_SEC);
	}

	if (!err)
		err = transport_connect(c->t);

	return err;
}

int conn_open(struct conn *c, const struct config *cfg,
	      const struct conn_opts *opts)
{
	int err;

	memset(c, 0, sizeof(*c));
	c->cfg = cfg;
	c->opts = *opts;

	/* Closed with the connection, also if this fails. */
	c->t = opts->transport;
	version_init(&c->v);
	packet_init(&c->p);
	kex_setup(&c->k, &c->p, &c->v, check_host_key, c);
	channels_init(&c->chans, &c->p, &c->k);
	prompt_init(&c->prompt, opts->tty);
	buf_init(&c->kexinit, PACKET_LEN_MAX);
	err = kh_name(c->name, cfg->host_name, cfg->port);
	if (err) {
		log_err("%s: not a host name macSSH can check", cfg->host_name);
		return err;
	}

	set_deadline(c);
	err = version_put(&c->v, &c->p.out);
	if (!err)
		err = start_transport(c);

	return err;
}

/* Hand what waits to be sent to the transport. */
static int write_out(struct conn *c)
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
static int read_in(struct conn *c)
{
	uint8_t data[CONN_READ_MAX];
	size_t len, used = 0;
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

	/* Heard from: the next keepalive is an interval away. */
	if (c->cfg->alive_interval > 0)
		c->alive_at = now_ms() +
			      (uint64_t)c->cfg->alive_interval * MS_PER_SEC;

	if (!c->v.done) {
		err = version_feed(&c->v, data, n, &used);
		if (err != -EAGAIN && err)
			return err;

		/*
		 * Our KEXINIT once the server has identified itself, as
		 * OpenSSH sends it. RFC 4253 section 4.2 lets us send it
		 * with our line, but GitHub's server closes the connection
		 * on a KEXINIT that arrives before it has sent its line.
		 */
		if (c->v.done) {
			err = kex_start(&c->k);
			if (err)
				return err;
		}
	}

	if (used < (size_t)n)
		return packet_feed(&c->p, data + used, n - used);

	return 0;
}

/* The message numbers macSSH knows; others get UNIMPLEMENTED. */
static bool known(uint8_t type)
{
	return (type >= SSH_MSG_DISCONNECT && type <= SSH_MSG_EXT_INFO) ||
	       type == SSH_MSG_KEXINIT || type == SSH_MSG_NEWKEYS ||
	       type == SSH_MSG_KEX_HYBRID_INIT ||
	       type == SSH_MSG_KEX_HYBRID_REPLY ||
	       (type >= SSH_MSG_USERAUTH_REQUEST &&
		type <= SSH_MSG_USERAUTH_BANNER) ||
	       type == SSH_MSG_USERAUTH_PK_OK ||
	       (type >= SSH_MSG_GLOBAL_REQUEST &&
		type <= SSH_MSG_CHANNEL_FAILURE);
}

/* RFC 4253 section 11.4: name the message just taken, and go on. */
static int unimplemented(struct conn *c)
{
	uint8_t msg[1 + BUF_U32_LEN] = { SSH_MSG_UNIMPLEMENTED };

	buf_store_u32(msg + 1, packet_recv_seq(&c->p));

	return packet_send(&c->p, msg, sizeof(msg));
}

/* Keep what a DISCONNECT says, for the message. */
static void note_disconnect(struct conn *c, const uint8_t *pl, size_t len)
{
	const uint8_t *text;
	uint8_t type;
	struct rd r;
	size_t n;

	c->disconnected = true;
	c->disconnect_keyed = c->k.done > 0;
	rd_init(&r, pl, len);
	if (rd_u8(&r, &type) || rd_u32(&r, &c->disconnect_code) ||
	    rd_string(&r, &text, &n))
		return;

	if (n >= sizeof(c->disconnect_text))
		n = sizeof(c->disconnect_text) - 1;

	memcpy(c->disconnect_text, text, n);
	c->disconnect_text[n] = '\0';
}

static int take(struct conn *c, const uint8_t *pl, size_t len)
{
	int err;

	if (pl[0] == SSH_MSG_DISCONNECT) {
		note_disconnect(c, pl, len);
		return -ECONNRESET;
	}

	if (pl[0] == SSH_MSG_KEXINIT && !c->k.done && !c->kexinit.len) {
		err = buf_put_bytes(&c->kexinit, pl, len);
		if (err)
			return err;
	}

	/* Nothing but the exchange may come before it is done. */
	err = kex_recv(&c->k, pl, len);

	return err == KEX_PASS ? -EPROTO : err;
}

/* Take what has come, up to the exchange's end or a question. */
static int take_keyed(struct conn *c)
{
	const uint8_t *pl;
	size_t len;
	int err;

	while (!c->k.done && !kex_waiting(&c->k)) {
		err = packet_next(&c->p, &pl, &len);
		if (err)
			return err == -EAGAIN ? 0 : err;

		err = take(c, pl, len);
		if (err)
			return err;
	}

	return 0;
}

/*
 * With a question out, what comes waits in the packet layer. Once that
 * is full nothing more is read until the answer: after its NEWKEYS the
 * server may send messages to ignore, as many as it likes.
 */
static bool full(const struct conn *c)
{
	return prompt_asking(&c->prompt) && !packet_room(&c->p);
}

/* Send and take bytes: 0 once some came, or -EAGAIN. */
static int move_keyed(struct conn *c)
{
	int err;

	err = write_out(c);
	if (err)
		return err;

	return full(c) ? -EAGAIN : read_in(c);
}

/* Wait for the server until the deadline, and for the person. */
static int wait_keyed(struct conn *c)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX + 1];
	bool asking = prompt_asking(&c->prompt);
	const uint8_t *data;
	int wait = -1, err;
	size_t len;

	/* The time the person takes is not the server's. */
	if (c->deadline && !asking) {
		uint64_t now = now_ms();

		if (now >= c->deadline)
			return -ETIMEDOUT;

		wait = c->deadline - now;
	}

	fds[TRANSPORT_POLLFDS_MAX] = prompt_pollfd(&c->prompt);
	packet_out(&c->p, &data, &len);
	err = transport_poll(c->lost || full(c) ? NULL : c->t, len, fds, 1,
			     wait);
	if (err && !asking)
		return err;

	if (err)
		c->lost = err;

	return prompt_process(&c->prompt, &fds[TRANSPORT_POLLFDS_MAX]);
}

/*
 * A server that goes while the person is asked about its host key does
 * not end the question: the key has signed, so a yes adds it all the
 * same, and the loss is told after.
 */
int conn_keyed(struct conn *c)
{
	int err;

	for (;;) {
		if (c->v.done) {
			err = take_keyed(c);
			if (err)
				return err;

			if (c->k.done && !c->lost)
				return write_out(c);
		}

		if (c->lost && !prompt_asking(&c->prompt))
			return c->lost;

		err = c->lost ? -EAGAIN : move_keyed(c);
		if (!err)
			continue;

		if (err != -EAGAIN && !prompt_asking(&c->prompt))
			return err;

		if (err != -EAGAIN)
			c->lost = err;

		err = wait_keyed(c);
		if (err)
			return err;
	}
}

/* A reply to the oldest of our global requests, in their order. */
static int replied(struct conn *c, const uint8_t *msg, size_t len)
{
	struct conn_reply r;

	if (!c->n_replies)
		return -EPROTO;

	r = c->replies[c->reply_first];
	c->reply_first = (c->reply_first + 1) % CONN_REPLIES_MAX;
	c->n_replies--;

	if (!r.fn)
		return 0;

	return r.fn(r.arg, msg[0] == SSH_MSG_REQUEST_SUCCESS, msg, len);
}

int conn_take(struct conn *c, const uint8_t **pl, size_t *len)
{
	int err;

	for (;;) {
		err = packet_next(&c->p, pl, len);
		if (err == -EAGAIN) {
			err = read_in(c);
			if (err)
				return err;

			continue;
		}

		if (err)
			return err;

		c->alive_missed = 0;

		if ((*pl)[0] == SSH_MSG_DISCONNECT) {
			note_disconnect(c, *pl, *len);
			return -ECONNRESET;
		}

		err = kex_recv(&c->k, *pl, *len);
		if (err < 0)
			return err;

		if (err != KEX_PASS)
			continue;

		switch ((*pl)[0]) {
		case SSH_MSG_IGNORE:
		case SSH_MSG_DEBUG:
		case SSH_MSG_UNIMPLEMENTED:
			continue;
		case SSH_MSG_REQUEST_SUCCESS:
		case SSH_MSG_REQUEST_FAILURE:
			err = replied(c, *pl, *len);
			if (err)
				return err;

			continue;
		}

		if (!known((*pl)[0])) {
			err = unimplemented(c);
			if (err)
				return err;

			continue;
		}

		return 0;
	}
}

int conn_flush(struct conn *c)
{
	return write_out(c);
}

int conn_global_request(struct conn *c, const uint8_t *msg, size_t len,
			conn_reply_fn fn, void *arg)
{
	const uint8_t *name;
	bool want_reply;
	uint8_t type;
	struct rd r;
	size_t n;
	int err;

	rd_init(&r, msg, len);
	if (rd_u8(&r, &type) || type != SSH_MSG_GLOBAL_REQUEST ||
	    rd_string(&r, &name, &n) || rd_bool(&r, &want_reply))
		return -EINVAL;

	if (want_reply && c->n_replies == CONN_REPLIES_MAX)
		return -ENOBUFS;

	/* During a rekey the packet layer holds it. */
	err = packet_send(&c->p, msg, len);
	if (err || !want_reply)
		return err;

	c->replies[(c->reply_first + c->n_replies++) % CONN_REPLIES_MAX] =
		(struct conn_reply){ fn, arg };

	return 0;
}

void conn_forget(struct conn *c, void *arg)
{
	for (size_t i = 0; i < c->n_replies; i++) {
		struct conn_reply *r =
			&c->replies[(c->reply_first + i) % CONN_REPLIES_MAX];

		if (r->arg == arg)
			r->fn = NULL;
	}
}

/* A global request with no fields of its own; its reply only counts. */
static int bare_request(struct conn *c, const char *name, bool want_reply)
{
	struct buf b;
	int err;

	buf_init(&b, CONN_BARE_REQUEST_MAX);
	err = buf_put_u8(&b, SSH_MSG_GLOBAL_REQUEST);
	if (!err)
		err = buf_put_cstring(&b, name);

	if (!err)
		err = buf_put_bool(&b, want_reply);

	if (!err)
		err = conn_global_request(c, b.data, b.len, NULL, NULL);

	buf_free(&b);

	return err;
}

static int keepalive(struct conn *c)
{
	/* No more owed than are kept: this one counts as missed. */
	if (c->n_replies == CONN_REPLIES_MAX)
		return 0;

	return bare_request(c, CONN_KEEPALIVE, true);
}

int conn_no_more_sessions(struct conn *c)
{
	if (strncmp(version_software(&c->v), OPENSSH, strlen(OPENSSH)))
		return 0;

	return bare_request(c, CONN_NO_MORE_SESSIONS, false);
}

int conn_alive(struct conn *c, int *timeout_ms)
{
	uint64_t interval = (uint64_t)c->cfg->alive_interval * MS_PER_SEC;
	uint64_t now;
	int err;

	*timeout_ms = -1;

	if (!interval)
		return 0;

	now = now_ms();

	if (!c->alive_at)
		c->alive_at = now + interval;

	if (now >= c->alive_at) {
		if (++c->alive_missed > c->cfg->alive_count_max) {
			c->alive_lost = true;
			return -ETIMEDOUT;
		}

		err = keepalive(c);
		if (err)
			return err;

		c->alive_at = now + interval;
	}

	*timeout_ms = c->alive_at - now;

	return 0;
}

int conn_ask(struct conn *c, const struct prompt_question *q,
	     prompt_done_fn done, void *arg)
{
	return prompt_ask(&c->prompt, q, done, arg);
}

int conn_wait(struct conn *c, struct pollfd *extra, size_t nextra,
	      int timeout_ms)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX + TRANSPORT_WAIT_EXTRA_MAX + 1];
	struct pollfd *own = fds + TRANSPORT_POLLFDS_MAX;
	const uint8_t *data;
	size_t len;
	int err;

	if (nextra > TRANSPORT_WAIT_EXTRA_MAX)
		return -EINVAL;

	err = write_out(c);
	if (err)
		return err;

	/* The question's first, then the caller's. */
	own[0] = prompt_pollfd(&c->prompt);

	for (size_t i = 0; i < nextra; i++)
		own[1 + i] = extra[i];

	packet_out(&c->p, &data, &len);
	err = transport_poll(c->t, len, fds, 1 + nextra, timeout_ms);

	for (size_t i = 0; i < nextra; i++)
		extra[i].revents = own[1 + i].revents;

	return err ? err : prompt_process(&c->prompt, &own[0]);
}

/* A local -EPERM, such as a firewall's, is no refusal. */
bool conn_refused(const struct conn *c, int err)
{
	return err == -EPERM && c->k.why != KEX_OK;
}

/*
 * Send DISCONNECT with @code, and give it a moment to go out and the
 * server time to end the connection: it may still be writing to us,
 * and would die of that before it reads ours if we closed first.
 */
static void say_goodbye(struct conn *c, uint32_t code)
{
	uint64_t end = now_ms() + CONN_CLOSE_MS;
	const uint8_t *data;
	struct buf bye;
	size_t len;
	int err;

	/* No description, no language tag. */
	buf_init(&bye, CONN_BYE_MAX);
	err = buf_put_u8(&bye, SSH_MSG_DISCONNECT);
	if (!err)
		err = buf_put_u32(&bye, code);

	if (!err)
		err = buf_put_cstring(&bye, "");

	if (!err)
		err = buf_put_cstring(&bye, "");

	if (!err)
		err = packet_send(&c->p, bye.data, bye.len);

	buf_free(&bye);

	if (err)
		return;

	for (;;) {
		uint8_t sink[CONN_READ_MAX];
		uint64_t now = now_ms();
		ssize_t n;

		/* Whatever keeps coming, at most CONN_CLOSE_MS. */
		if (now >= end || write_out(c))
			return;

		packet_out(&c->p, &data, &len);

		/* Out: what comes now is not read, but waited past. */
		if (!len) {
			n = transport_read(c->t, sink, sizeof(sink));
			if (!n || (n < 0 && n != -EAGAIN))
				return;

			if (n > 0)
				continue;
		}

		if (transport_wait(c->t, len, NULL, 0, end - now))
			return;
	}
}

/* Why a failed key exchange ends, as RFC 10042 section 2.1 asks. */
static uint32_t failure_code(const struct conn *c)
{
	if (c->k.why == KEX_HOST_KEY_REFUSED)
		return SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE;

	if (c->k.err == -EPROTO)
		return SSH_DISCONNECT_PROTOCOL_ERROR;

	return SSH_DISCONNECT_KEY_EXCHANGE_FAILED;
}

void conn_close(struct conn *c)
{
	prompt_cancel(&c->prompt);

	/* Goodbye if keyed; if the exchange failed, say so. */
	if (c->t && !c->disconnected && c->k.done && !c->k.err)
		say_goodbye(c, SSH_DISCONNECT_BY_APPLICATION);
	else if (c->t && !c->disconnected && c->k.err)
		say_goodbye(c, failure_code(c));

	transport_close(c->t);
	c->t = NULL;
	channels_free(&c->chans);
	kex_free(&c->k);
	packet_free(&c->p);
	buf_free(&c->kexinit);
}
