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
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

/* How long closing waits for our DISCONNECT to go out. */
#define CONN_CLOSE_MS	1000
#define MS_PER_SEC	1000
#define NS_PER_MS	1000000
/* What a keepalive asks for, as OpenSSH's do. */
#define CONN_KEEPALIVE	"keepalive@openssh.com"
#define CONN_KEEPALIVE_MAX \
	(1 + BUF_U32_LEN + sizeof(CONN_KEEPALIVE) + 1)
/* Bytes taken from the transport at a time. */
#define CONN_READ_MAX	16384
/* Our DISCONNECT: message number, reason and two empty strings. */
#define CONN_BYE_MAX	(1 + 3 * sizeof(uint32_t))
/* The most of one DEBUG message of a server that is shown. */
#define CONN_DEBUG_TEXT_MAX	900
/* For stderr and the terminal. */
#define OTHER_TYPE_FMT	"%s is known with a %s key in %s:%lu, which macSSH " \
			"cannot check this key against"
#define DAMAGED_FMT	"%s is known in %s:%lu, but the key there cannot " \
			"be read, so this one cannot be checked against it"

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

bool conn_out_of_time(const struct conn *c)
{
	return !c->k.done && c->deadline && now_ms() >= c->deadline;
}

static int look_up(struct conn *c, const uint8_t *pub)
{
	/* The user's files, then the system's. */
	const struct config_files *lists[] = {
		&c->cfg->user_known_hosts, &c->cfg->global_known_hosts,
	};
	char plain[KH_NAME_MAX + 1];
	int err;

	/* A key revoked for the host without a port is so on every port. */
	err = kh_name(plain, c->cfg->host_name, KH_DEFAULT_PORT);
	if (err)
		return err;

	kh_result_init(&c->kh);

	for (size_t i = 0; i < ARRAY_SIZE(lists); i++) {
		const struct config_files *f = lists[i];

		for (size_t j = 0; j < f->n; j++) {
			err = kh_check_file(f->path[j], c->name, plain, pub,
					    &c->kh);

			/* Without every file, a changed key could pass. */
			if (err) {
				/* It has said that a line is too long. */
				if (err != -EMSGSIZE)
					log_err("cannot read %s: %s",
						f->path[j], strerror(-err));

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

	if (c->kh.damaged.file)
		log_err(DAMAGED_FMT, c->name, c->kh.damaged.file,
			c->kh.damaged.line);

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

/* A revoked key that cannot be read may be any, so also the server's. */
static int say_maybe_revoked(struct conn *c, const char *fp)
{
	const struct kh_place *at = &c->kh.damaged_revoked;

	log_err("%s: the host key %s may be the one that is revoked in "
		"%s:%lu: the key there cannot be read", c->name, fp, at->file,
		at->line);
	log_err("correct that line, or remove it if its key need not be "
		"refused, and connect again");

	return refuse(c);
}

/*
 * Whether the host is known, but by lines that do not say if this is its
 * key: one with another type of key, or one that cannot be read.
 */
static bool known_otherwise(const struct conn *c)
{
	return c->kh.other || c->kh.damaged.file;
}

static void say_known_otherwise(const struct conn *c)
{
	if (c->kh.other)
		log_err(OTHER_TYPE_FMT, c->name, c->kh.other_type,
			c->kh.other_at.file, c->kh.other_at.line);

	if (c->kh.damaged.file)
		log_err(DAMAGED_FMT, c->name, c->kh.damaged.file,
			c->kh.damaged.line);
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

/*
 * Ask on the terminal: PROMPT_YES, PROMPT_NO, -ENXIO if there is none,
 * or an error.
 */
static int ask(struct conn *c, const char *fp)
{
	int fd, err;

	if (!c->opts.tty)
		return -ENXIO;

	fd = open(c->opts.tty, O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		return -ENXIO;

	err = prompt_say(fd, "The authenticity of host '%s' cannot be "
			 "established.", c->name);
	if (!err)
		err = prompt_say(fd, "Its %s key fingerprint is %s.",
				 KEX_HOST_KEY_ALG, fp);

	if (!err && c->kh.other)
		err = prompt_say(fd, OTHER_TYPE_FMT ".", c->name,
				 c->kh.other_type, c->kh.other_at.file,
				 c->kh.other_at.line);

	if (!err && c->kh.damaged.file)
		err = prompt_say(fd, DAMAGED_FMT ".", c->name,
				 c->kh.damaged.file, c->kh.damaged.line);

	if (!err)
		err = prompt_host_key(fd, fp);

	close(fd);

	/* The time the person took is not the server's. */
	set_deadline(c);

	return err;
}

static int new_host(struct conn *c, const char *fp)
{
	int answer;

	if (c->opts.probe) {
		/* The line that is printed may take its place. */
		if (c->kh.damaged.file)
			log_warn(DAMAGED_FMT, c->name, c->kh.damaged.file,
				 c->kh.damaged.line);

		c->key = CONN_KEY_PROBED;
		return 0;
	}

	if (c->cfg->strict == CONFIG_STRICT_YES) {
		say_known_otherwise(c);
		log_err("%s: the host key %s is not known, and "
			"StrictHostKeyChecking yes refuses unknown hosts",
			c->name, fp);
		return refuse(c);
	}

	/* A key that cannot be remembered would be taken every time. */
	if (!c->cfg->user_known_hosts.n) {
		say_known_otherwise(c);
		log_err("%s: UserKnownHostsFile is none, so the new key %s "
			"cannot be remembered, and it is not taken", c->name,
			fp);
		return refuse(c);
	}

	/* Only a person who was asked may take it over another one. */
	if (c->cfg->strict == CONFIG_STRICT_ACCEPT_NEW && known_otherwise(c)) {
		say_known_otherwise(c);
		log_err("%s: StrictHostKeyChecking accept-new does not take "
			"its new key %s without asking", c->name, fp);
		return refuse(c);
	}

	if (c->cfg->strict == CONFIG_STRICT_ACCEPT_NEW)
		return add_key(c, fp);

	answer = ask(c, fp);
	if (answer == PROMPT_YES)
		return add_key(c, fp);

	if (answer == PROMPT_NO) {
		log_err("%s: the host key %s was not taken", c->name, fp);
		return refuse(c);
	}

	if (answer != -ENXIO) {
		log_err("%s: cannot ask on %s: %s", c->name, c->opts.tty,
			strerror(-answer));
		c->key = CONN_KEY_REFUSED;
		return answer;
	}

	say_known_otherwise(c);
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

	/* Whatever else is known of the key. */
	if (c->kh.status != KH_REVOKED_KEY && c->kh.damaged_revoked.file)
		return say_maybe_revoked(c, fp);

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

/*
 * What to return if the transport gave @err in use, 0 if it is none. An
 * end and a timeout mean the same whoever finds them, and stay.
 */
static int lost(struct conn *c, int err)
{
	if (!err || err == -ECONNRESET || err == -ETIMEDOUT)
		return err;

	c->lost = err;

	return -ENOLINK;
}

static int start_transport(struct conn *c)
{
	const struct config *cfg = c->cfg;
	char port[CONFIG_PORT_SIZE];
	int err;

	if (cfg->proxy_command) {
		err = transport_command_new(&c->t, cfg->proxy_command);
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
	version_init(&c->v);
	packet_init(&c->p);
	kex_setup(&c->k, &c->p, &c->v, check_host_key, c);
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

/*
 * Hand what waits to be sent to the transport, or drop it once the
 * server takes no more.
 */
static int write_out(struct conn *c)
{
	const uint8_t *data;
	size_t len;
	ssize_t n;

	packet_out(&c->p, &data, &len);
	if (!len)
		return 0;

	n = c->read_until ? (ssize_t)len : transport_write(c->t, data, len);
	if (n == -EAGAIN)
		return 0;

	if (n == -EPIPE || n == -ECONNRESET) {
		c->read_until = now_ms() + CONN_CLOSE_MS;
		n = len;
	}

	if (n < 0)
		return lost(c, n);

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
		return n == -EAGAIN ? n : lost(c, n);

	c->read_at = now_ms();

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

/*
 * A DEBUG message, as RFC 4253 section 11.3 asks: shown if always_display
 * is TRUE, else only with -v; line by line, as the server's words. A NUL
 * ends a line too, and a CR before a line's end is dropped.
 */
static int say_debug(const struct conn *c, const uint8_t *pl, size_t len)
{
	const uint8_t *msg, *lang;
	size_t n, lang_len, end;
	uint8_t type;
	bool always;
	struct rd r;

	rd_init(&r, pl, len);
	if (rd_u8(&r, &type) || rd_bool(&r, &always) ||
	    rd_string(&r, &msg, &n) || rd_string(&r, &lang, &lang_len))
		return -EBADMSG;

	if (n > CONN_DEBUG_TEXT_MAX)
		n = CONN_DEBUG_TEXT_MAX;

	for (size_t at = 0; at < n; at = end + 1) {
		size_t shown;

		for (end = at; end < n && msg[end] && msg[end] != '\n'; end++)
			;

		shown = end - at;
		if (shown && msg[end - 1] == '\r')
			shown--;

		log_msg(always ? LOG_INFO : LOG_DEBUG, "%s says: %.*s", c->name,
			(int)shown, (const char *)msg + at);
	}

	return 0;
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

int conn_keyed(struct conn *c)
{
	const uint8_t *pl;
	int err = 0, wait;
	size_t len;

	for (;;) {
		while (c->v.done &&
		       (err = packet_next(&c->p, &pl, &len)) == 0) {
			err = take(c, pl, len);
			if (err)
				return err;

			if (c->k.done)
				return write_out(c);
		}

		if (c->v.done && err != -EAGAIN)
			return err;

		err = write_out(c);
		if (err)
			return err;

		err = read_in(c);
		if (!err)
			continue;

		if (err != -EAGAIN)
			return err;

		wait = -1;

		if (c->deadline) {
			uint64_t now = now_ms();

			if (now >= c->deadline)
				return -ETIMEDOUT;

			wait = c->deadline - now;
		}

		err = conn_wait(c, NULL, 0, wait);
		if (err)
			return err;
	}
}

/*
 * A whole packet that passed its check is a sign of life, as of when it
 * came: the next keepalive is an interval away. Bytes alone are not.
 * They may be anyone's, who has changed a length on the way and keeps us
 * waiting for the rest.
 */
static void heard(struct conn *c)
{
	uint64_t interval = (uint64_t)c->cfg->alive_interval * MS_PER_SEC;

	c->alive_missed = 0;

	if (interval)
		c->alive_at = c->read_at + interval;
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

		heard(c);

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
		case SSH_MSG_DEBUG:
			err = say_debug(c, *pl, *len);
			if (err)
				return err;

			continue;
		case SSH_MSG_IGNORE:
		case SSH_MSG_UNIMPLEMENTED:
			continue;
		case SSH_MSG_REQUEST_SUCCESS:
		case SSH_MSG_REQUEST_FAILURE:
			/* Replies to ours, in their order. */
			c->reply_for = CONN_REPLY_NONE;

			if (!c->n_replies)
				break;

			c->reply_for = c->replies[c->reply_first];
			c->reply_first = (c->reply_first + 1) %
					 CONN_REPLIES_MAX;
			c->n_replies--;

			if (c->reply_for == CONN_REPLY_KEEPALIVE)
				continue;
			break;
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
			enum conn_reply kind)
{
	int err;

	if (c->n_replies == CONN_REPLIES_MAX)
		return -ENOBUFS;

	/* During a rekey the packet layer holds it. */
	err = packet_send(&c->p, msg, len);
	if (err)
		return err;

	c->replies[(c->reply_first + c->n_replies++) % CONN_REPLIES_MAX] =
		kind;

	return 0;
}

static int keepalive(struct conn *c)
{
	struct buf b;
	int err;

	/* No more owed than are kept: this one counts as missed. */
	if (c->n_replies == CONN_REPLIES_MAX)
		return 0;

	buf_init(&b, CONN_KEEPALIVE_MAX);
	err = buf_put_u8(&b, SSH_MSG_GLOBAL_REQUEST);
	if (!err)
		err = buf_put_cstring(&b, CONN_KEEPALIVE);

	if (!err)
		err = buf_put_bool(&b, true);

	if (!err)
		err = conn_global_request(c, b.data, b.len,
					  CONN_REPLY_KEEPALIVE);

	buf_free(&b);

	return err;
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
		/* We may have been held up since we last read. */
		err = read_in(c);
		if (!err)
			*timeout_ms = 0;

		if (err != -EAGAIN)
			return err;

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

/*
 * Once the server takes no more, it is waited for until read_until, in
 * @timeout_ms, -1 for ever, if that is less. Then whatever has come
 * since we last read still counts, as we may have been held up.
 */
static int wait_last(struct conn *c, int *timeout_ms)
{
	uint64_t now = now_ms();
	int left = 0, err;

	if (!c->read_until)
		return 0;

	if (now < c->read_until) {
		left = c->read_until - now;
	} else {
		err = read_in(c);
		if (err)
			return err == -EAGAIN ? -ECONNRESET : err;
	}

	if (*timeout_ms < 0 || left < *timeout_ms)
		*timeout_ms = left;

	return 0;
}

int conn_wait(struct conn *c, struct pollfd *extra, size_t nextra,
	      int timeout_ms)
{
	int err = write_out(c);
	const uint8_t *data;
	size_t len;

	if (err)
		return err;

	err = wait_last(c, &timeout_ms);
	if (err)
		return err;

	packet_out(&c->p, &data, &len);

	return lost(c, transport_wait(c->t, len, extra, nextra, timeout_ms));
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

		/* One who takes no more does not hear it. */
		if (c->read_until)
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
	/* Goodbye if keyed; if the exchange failed, say so. */
	if (c->t && !c->disconnected && c->k.done && !c->k.err)
		say_goodbye(c, SSH_DISCONNECT_BY_APPLICATION);
	else if (c->t && !c->disconnected && c->k.err)
		say_goodbye(c, failure_code(c));

	transport_close(c->t);
	c->t = NULL;
	kex_free(&c->k);
	packet_free(&c->p);
	buf_free(&c->kexinit);
}
