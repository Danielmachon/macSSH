// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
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

static int look_up(const struct conn *c, const char *name, const uint8_t *pub,
		   struct kh_result *kh)
{
	/* The user's files, then the system's. */
	const struct config_files *lists[] = {
		&c->cfg->user_known_hosts, &c->cfg->global_known_hosts,
	};

	kh_result_init(kh);

	for (size_t i = 0; i < ARRAY_SIZE(lists); i++) {
		const struct config_files *f = lists[i];

		for (size_t j = 0; j < f->n; j++) {
			int err = kh_check_file(f->path[j], name, pub, kh);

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

/*
 * For a new host on another port than 22, whether the key is known, or
 * revoked, under the host's name alone. As OpenSSH does: the servers on
 * one host often have the same key. Another key there says nothing.
 */
static int look_up_plain(struct conn *c, const uint8_t *pub)
{
	const struct config *cfg = c->cfg;
	char name[KH_NAME_MAX + 1];
	struct kh_result kh;
	int err;

	if (cfg->host_key_alias || cfg->port == KH_DEFAULT_PORT)
		return 0;

	err = kh_name(name, cfg->host_name, KH_DEFAULT_PORT);
	if (!err)
		err = look_up(c, name, pub, &kh);

	if (err || kh.status == KH_NEW || kh.status == KH_CHANGED)
		return err;

	log_debug("%s: the host key is listed for %s", c->name, name);
	c->kh = kh;
	c->by_plain_name = true;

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

static int say_revoked(struct conn *c, const char *name, const char *fp,
		       const struct kh_place *at)
{
	log_err("%s: the host key %s is revoked in %s:%lu", name, fp, at->file,
		at->line);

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

/* The terminal to ask on, or -ENXIO if there is none. */
static int open_tty(const struct conn *c)
{
	int fd = -1;

	if (c->opts.tty)
		fd = open(c->opts.tty, O_RDWR | O_NOCTTY | O_CLOEXEC);

	return fd < 0 ? -ENXIO : fd;
}

/*
 * Ask on the terminal: PROMPT_YES, PROMPT_NO, -ENXIO if there is none,
 * or an error.
 */
static int ask(struct conn *c, const char *fp)
{
	int fd = open_tty(c), err;

	if (fd < 0)
		return fd;

	err = prompt_say(fd, "The authenticity of host '%s' cannot be "
			 "established.", c->name);
	if (!err)
		err = prompt_say(fd, "Its %s key fingerprint is %s.",
				 KEX_HOST_KEY_ALG, fp);

	if (!err && c->kh.other)
		err = prompt_say(fd, OTHER_TYPE_FMT ".", c->name,
				 c->kh.other_type, c->kh.other_at.file,
				 c->kh.other_at.line);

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

	/* As OpenSSH's confirm(): BatchMode's answer is no. */
	if (c->cfg->batch_mode) {
		if (c->kh.other)
			say_other_type(c);

		log_err("%s: the host key %s is not known, and BatchMode asks "
			"nothing; macssh --probe %s shows the line to add to "
			"known_hosts once the key is checked", c->name, fp,
			c->cfg->host);
		return refuse(c);
	}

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

	if (c->kh.other)
		say_other_type(c);

	log_err("%s: the host key %s is not known and there is no terminal "
		"to ask on; macssh --probe %s shows the line to add to "
		"known_hosts once the key is checked", c->name, fp,
		c->cfg->host);

	return refuse(c);
}

/* The same for a key that is not the one known for the server's address. */
static int ask_ip(struct conn *c, const char *fp)
{
	int fd = open_tty(c), err;

	if (fd < 0)
		return fd;

	err = prompt_say(fd, "The address of host '%s', %s, is known with "
			 "another key, in %s:%lu.", c->name, c->ip_name,
			 c->ip_kh.at.file, c->ip_kh.at.line);
	if (!err)
		err = prompt_say(fd, "The %s key fingerprint of the server is "
				 "%s.", KEX_HOST_KEY_ALG, fp);

	if (!err)
		err = prompt_host_key(fd, fp);

	close(fd);
	set_deadline(c);

	return err;
}

static int ip_changed(struct conn *c, const char *fp)
{
	int answer = PROMPT_NO;

	if (c->cfg->strict == CONFIG_STRICT_ASK && !c->cfg->batch_mode &&
	    !c->opts.probe)
		answer = ask_ip(c, fp);

	if (answer == PROMPT_YES)
		return 0;

	log_err("%s: the host key %s is not the one known for its address "
		"%s, in %s:%lu", c->name, fp, c->ip_name, c->ip_kh.at.file,
		c->ip_kh.at.line);
	log_err("the name may lead to another server than it should, or the "
		"address was given to another host; if %s is right, remove "
		"that line and connect again", fp);

	return refuse(c);
}

static bool is_loopback(const struct sockaddr_storage *sa)
{
	const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
	const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;

	if (sa->ss_family == AF_INET6)
		return IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr);

	return ntohl(sin->sin_addr.s_addr) >> IN_CLASSA_NSHIFT ==
	       IN_LOOPBACKNET;
}

/*
 * The server's address as known_hosts has it, for CheckHostIP. There is
 * none behind a ProxyCommand. One of this machine's own says nothing, as
 * in OpenSSH, nor does one that is the name just looked up.
 */
static int name_ip(struct conn *c, unsigned int port)
{
	const struct config *cfg = c->cfg;
	struct sockaddr_storage sa;
	char ip[NI_MAXHOST];
	socklen_t len;
	int err;

	if (!cfg->check_host_ip)
		return 0;

	err = transport_peer(c->t, &sa, &len);
	if (err)
		return err == -ENOTSUP ? 0 : err;

	if (is_loopback(&sa))
		return 0;

	if (getnameinfo((struct sockaddr *)&sa, len, ip, sizeof(ip), NULL, 0,
			NI_NUMERICHOST))
		return -EINVAL;

	err = kh_name(c->ip_name, ip, port);
	if (!err && !strcmp(c->ip_name, c->name))
		c->ip_name[0] = '\0';

	return err;
}

static int check_ip_at(struct conn *c, unsigned int port, const uint8_t *pub,
		       const char *fp)
{
	int err = name_ip(c, port);

	if (!err && !c->ip_name[0])
		return 0;

	if (err) {
		log_err("%s: cannot check the server's address: %s", c->name,
			strerror(-err));
		return refuse(c);
	}

	err = look_up(c, c->ip_name, pub, &c->ip_kh);
	if (err) {
		c->key = CONN_KEY_REFUSED;
		return err;
	}

	if (c->ip_kh.status == KH_REVOKED_KEY)
		return say_revoked(c, c->ip_name, fp, &c->ip_kh.at);

	return c->ip_kh.status == KH_CHANGED ? ip_changed(c, fp) : 0;
}

static int check_ip(struct conn *c, const uint8_t *pub, const char *fp)
{
	int err = check_ip_at(c, c->cfg->port, pub, fp);

	/* Known without the port: then its address is looked up so, too. */
	if (!err && c->by_plain_name)
		err = check_ip_at(c, KH_DEFAULT_PORT, pub, fp);

	return err;
}

/*
 * The key was taken for the host, so it is its address's from now on. As
 * with OpenSSH, not if it is only listed for the host's other port.
 */
static void add_ip(struct conn *c)
{
	const struct config_files *f = &c->cfg->user_known_hosts;
	int err;

	if (!c->ip_name[0] || c->ip_kh.status != KH_NEW || !f->n ||
	    c->opts.probe || c->cfg->strict == CONFIG_STRICT_YES ||
	    c->key == CONN_KEY_UNSAVED || c->by_plain_name)
		return;

	err = kh_add(f->path[0], c->ip_name, c->host_pub,
		     c->cfg->hash_known_hosts, c->opts.ssh_dir);
	if (err)
		log_warn("cannot add the address %s of %s to %s: %s",
			 c->ip_name, c->name, f->path[0], strerror(-err));
	else
		log_info("%s: its address %s added to %s", c->name, c->ip_name,
			 f->path[0]);
}

/*
 * With HostKeyFingerprint the user has said which keys the host may have,
 * so known_hosts is only asked for revoked ones, and is left as it is.
 */
static int check_pinned(struct conn *c, const char *fp)
{
	const struct config_list *l = &c->cfg->fingerprints;

	if (c->kh.status == KH_REVOKED_KEY)
		return say_revoked(c, c->name, fp, &c->kh.at);

	for (size_t i = 0; i < l->n; i++) {
		if (!strcmp(l->item[i], fp)) {
			c->key = CONN_KEY_PINNED;
			return 0;
		}
	}

	log_err("%s: the host key %s is not one that HostKeyFingerprint has: "
		"someone may be intercepting the connection, or the server's "
		"key was replaced", c->name, fp);

	return refuse(c);
}

/* The host key callback: the key has signed the exchange hash. */
static int check_host_key(void *arg, const uint8_t *pub, size_t len)
{
	char fp[HOSTKEY_FP_SIZE];
	struct conn *c = arg;
	bool pinned;
	int err;

	if (len != sizeof(c->host_pub))
		return -EINVAL;

	memcpy(c->host_pub, pub, len);
	err = hostkey_fingerprint(pub, fp);
	if (!err)
		err = look_up(c, c->name, pub, &c->kh);

	/* A pinned key may be revoked there, whatever is known here. */
	pinned = c->cfg->fingerprints.n;
	if (!err && (c->kh.status == KH_NEW ||
		     (pinned && c->kh.status != KH_REVOKED_KEY)))
		err = look_up_plain(c, pub);

	if (err) {
		c->key = CONN_KEY_REFUSED;
		return err;
	}

	if (pinned)
		return check_pinned(c, fp);

	/* Before a new host is asked about, and added. */
	if (c->kh.status == KH_KNOWN || c->kh.status == KH_NEW) {
		err = check_ip(c, pub, fp);
		if (err)
			return err;
	}

	switch (c->kh.status) {
	case KH_KNOWN:
		c->key = CONN_KEY_KNOWN;
		break;
	case KH_REVOKED_KEY:
		err = say_revoked(c, c->name, fp, &c->kh.at);
		break;
	case KH_CHANGED:
		err = say_changed(c, fp);
		break;
	case KH_NEW:
		err = new_host(c, fp);
		break;
	}

	if (!err)
		add_ip(c);

	return err;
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
	const char *alias;
	int err;

	memset(c, 0, sizeof(*c));
	c->cfg = cfg;
	c->opts = *opts;
	version_init(&c->v);
	packet_init(&c->p);
	kex_setup(&c->k, &c->p, &c->v, check_host_key, c);
	buf_init(&c->kexinit, PACKET_LEN_MAX);
	alias = cfg->host_key_alias;
	err = alias ? kh_alias(c->name, alias) :
		      kh_name(c->name, cfg->host_name, cfg->port);
	if (err) {
		log_err("%s: not a host name macSSH can check",
			alias ? alias : cfg->host_name);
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

static int run_keyed(struct conn *c)
{
	const uint8_t *pl, *data;
	size_t len, out_len;
	int err = 0, wait;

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

		packet_out(&c->p, &data, &out_len);
		err = transport_wait(c->t, out_len, NULL, 0, wait);
		if (err)
			return err;
	}
}

int conn_keyed(struct conn *c)
{
	int err;

	err = run_keyed(c);

	/* The transport's timeout is ConnectTimeout too; the kernel's not. */
	if (err == -ETIMEDOUT && c->deadline && now_ms() >= c->deadline)
		c->late = true;

	return err;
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

int conn_wait(struct conn *c, struct pollfd *extra, size_t nextra,
	      int timeout_ms)
{
	int err = write_out(c);
	const uint8_t *data;
	size_t len;

	if (err)
		return err;

	packet_out(&c->p, &data, &len);

	return transport_wait(c->t, len, extra, nextra, timeout_ms);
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
