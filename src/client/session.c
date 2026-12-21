// SPDX-License-Identifier: GPL-3.0-or-later

/* For environ, which SendEnv's patterns are matched against. */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include "client/agent.h"
#include "client/explain.h"
#include "client/hostkey.h"
#include "client/hostkeys.h"
#include "client/keyfile.h"
#include "client/session.h"
#include "client/ttymodes.h"
#include "core/channel.h"
#include "core/ssh.h"
#include "core/userauth.h"
#include "util/log.h"
#include "util/match.h"
#include "util/mem.h"

#define FROM_AGENT	"the agent"
#define KEYS_MAX	(SESSION_AGENT_KEYS_MAX + CONFIG_LIST_MAX)
/* Most variables SendEnv sends. */
#define ENV_MAX		64
/* The requests sent when the channel opens: a pty, variables, the command. */
#define REQUESTS_MAX	(1 + ENV_MAX + 1)
/* Wake-ups taken from SIGWINCH's pipe at once. */
#define WINCH_DRAIN	16
/* Exit status 255 aside, the low byte of the remote's is ours. */
#define EXIT_BYTE	0xff
/*
 * Output waiting to go, up to which stdin is read: another message of
 * data, what a key exchange sends, and what it held back, always fit
 * after it.
 */
#define OUT_LOW		CHANNEL_PACKET
_Static_assert(OUT_LOW + 2 * CHANNEL_PACKET + KEX_OUT_ROOM +
	       PACKET_HELD_SENT_MAX <= PACKET_OUT_MAX,
	       "room in the packet layer's output");

/* Our descriptors polled: stdin, stdout, stderr and SIGWINCH's pipe. */
enum {
	SLOT_IN, SLOT_OUT, SLOT_ERR, STD_SLOTS,
	SLOT_WINCH = STD_SLOTS, LOCAL_FDS,
};
/* The ends of a pipe(2). */
enum { PIPE_READ, PIPE_WRITE, PIPE_ENDS };

/* What the session's requests were, so that each reply can be read. */
enum request { REQ_PTY, REQ_ENV, REQ_COMMAND };

/* Signals that end us, after we put back what we changed. */
static const int fatal[] = { SIGHUP, SIGTERM, SIGQUIT, SIGINT };

/* A key to try: the agent's, or a file's with its private key. */
struct key {
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	const char *from;
	struct crypto_sig_key *priv;
};

struct login {
	struct conn *c;
	struct agent agent;
	struct key keys[KEYS_MAX];
	size_t n;
};

static int sign_request(void *arg, const uint8_t *pub, const uint8_t *data,
			size_t len, uint8_t sig[CRYPTO_SIG_LEN])
{
	struct login *l = arg;

	for (size_t i = 0; i < l->n; i++) {
		const struct key *k = &l->keys[i];
		char fp[HOSTKEY_FP_SIZE];
		int err;

		if (memcmp(k->pub, pub, sizeof(k->pub)))
			continue;
		if (k->priv)
			err = crypto_sig_sign(k->priv, data, len, sig,
					      CRYPTO_SIG_LEN);
		else
			err = agent_sign(&l->agent, pub, data, len, sig);
		/* The next key is tried. */
		if (err && !hostkey_fingerprint(pub, fp))
			log_warn("%s did not sign with %s: %s", k->from, fp,
				 err == -EPERM ? "refused" : strerror(-err));
		return err;
	}

	return -ENOKEY;
}

static bool have(const struct login *l, const uint8_t *pub)
{
	for (size_t i = 0; i < l->n; i++) {
		if (!memcmp(l->keys[i].pub, pub, CRYPTO_SIG_PUB_LEN))
			return true;
	}

	return false;
}

static const char *agent_path(const struct config *cfg)
{
	if (!cfg->identity_agent)
		return NULL;
	if (!strcmp(cfg->identity_agent, CONFIG_AGENT_FROM_ENV))
		return getenv(CONFIG_AGENT_FROM_ENV);

	return cfg->identity_agent;
}

/* The agent's keys, if there is an agent. */
static void add_agent_keys(struct login *l)
{
	struct agent_key keys[SESSION_AGENT_KEYS_MAX];
	const char *path = agent_path(l->c->cfg);
	size_t n;
	int err;

	if (!path || !*path)
		return;
	err = agent_open(&l->agent, path);
	if (err) {
		log_debug("no agent at %s: %s", path, strerror(-err));
		return;
	}
	err = agent_keys(&l->agent, keys, ARRAY_SIZE(keys), &n);
	if (err) {
		log_warn("the agent at %s: %s", path, strerror(-err));
		agent_close(&l->agent);
		return;
	}
	for (size_t i = 0; i < n; i++) {
		memcpy(l->keys[l->n].pub, keys[i].pub, CRYPTO_SIG_PUB_LEN);
		l->keys[l->n++].from = FROM_AGENT;
	}
}

/* Say why the key file @path is not used. */
static void say_file(const char *path, int err)
{
	switch (err) {
	case -ENOENT:
		log_debug("%s: no such file", path);
		break;
	case -EKEYREJECTED:
		log_warn("%s has a passphrase: add it to ssh-agent with "
			 "ssh-add", path);
		break;
	case -EPERM:
		log_err("%s may be read by others, so it is not used; "
			"chmod 600 %s", path, path);
		break;
	case -ENOKEY:
		log_debug("%s: not an %s key", path, KEX_HOST_KEY_ALG);
		break;
	default:
		log_warn("%s: %s", path, strerror(-err));
		break;
	}
}

/* The identity files' keys that the agent does not hold already. */
static void add_file_keys(struct login *l)
{
	const struct config_list *ids = &l->c->cfg->identities;

	for (size_t i = 0; i < ids->n && l->n < KEYS_MAX; i++) {
		struct key *k = &l->keys[l->n];
		struct keyfile kf;
		int err = keyfile_read(ids->item[i], &kf);

		if (err) {
			say_file(ids->item[i], err);
			continue;
		}
		if (!have(l, kf.pub))
			err = crypto_sig_key_new(&k->priv, kf.priv,
						 sizeof(kf.priv));
		else
			err = -EEXIST;
		memcpy(k->pub, kf.pub, sizeof(k->pub));
		keyfile_wipe(&kf);
		if (err == -EEXIST)
			continue;
		if (err) {
			say_file(ids->item[i], err);
			continue;
		}
		k->from = ids->item[i];
		l->n++;
	}
}

static void free_keys(struct login *l)
{
	for (size_t i = 0; i < l->n; i++)
		crypto_sig_key_free(l->keys[i].priv);
	agent_close(&l->agent);
}

/*
 * A banner, line by line, so that its lines stay lines; a CR before a
 * line's end is part of it (RFC 4252 section 5.4 asks for CRLF).
 */
static void say_banner(const char *text)
{
	while (*text) {
		size_t n = strcspn(text, "\n"), len = n;

		if (len && text[len - 1] == '\r')
			len--;
		log_info("%.*s", (int)len, text);
		text += n + !!text[n];
	}
}

static int say_refused(const struct login *l, const struct userauth *ua,
		       int err)
{
	const char *name = l->c->name;

	if (err == -ENOTSUP)
		log_err("%s does not take %s user keys: its server-sig-algs "
			"does not list them", name, KEX_HOST_KEY_ALG);
	if (err != -EACCES)
		return err;
	if (ua->partial)
		log_err("%s: the key was taken, but more is wanted: %s",
			name, ua->methods);
	else if (!strstr(ua->methods, "publickey"))
		log_err("%s takes no public keys, only: %s", name,
			ua->methods);
	else
		log_err("%s: permission denied for %s, with %zu key%s tried",
			name, ua->user, l->n, l->n == 1 ? "" : "s");

	return err;
}

/* Take messages until logged in. */
static int run_login(struct login *l, struct userauth *ua)
{
	char fp[HOSTKEY_FP_SIZE];
	const uint8_t *pl;
	size_t len, next = 0;
	int ret = userauth_start(ua);

	while (ret >= 0) {
		ret = conn_take(l->c, &pl, &len);
		if (ret == -EAGAIN) {
			ret = conn_wait(l->c, NULL, 0, -1);
			continue;
		}
		if (ret)
			break;
		ret = userauth_recv(ua, pl, len);
		switch (ret) {
		case USERAUTH_DONE:
			return 0;
		case USERAUTH_BANNER_SHOWN:
			say_banner(ua->banner);
			break;
		case USERAUTH_NEXT_KEY:
			if (next == l->n)
				return say_refused(l, ua, -EACCES);
			if (!hostkey_fingerprint(l->keys[next].pub, fp))
				log_debug("trying the key %s from %s", fp,
					  l->keys[next].from);
			ret = userauth_try(ua, l->keys[next++].pub);
			break;
		case USERAUTH_PASS:
			/* OpenSSH sends EXT_INFO again before success. */
			if (pl[0] == SSH_MSG_EXT_INFO)
				ret = kex_ext_info(&l->c->k, pl, len);
			else
				ret = -EPROTO;
			break;
		}
	}

	return say_refused(l, ua, ret);
}

int session_login(struct conn *c)
{
	struct login l = { .c = c, .agent = { .fd = -1 } };
	struct userauth ua;
	int err;

	add_agent_keys(&l);
	add_file_keys(&l);
	if (!l.n) {
		log_err("no %s key to log in with: make one with ssh-keygen "
			"-t mldsa44-ed25519, or add one to ssh-agent",
			KEX_HOST_KEY_ALG);
		free_keys(&l);
		return -ENOKEY;
	}
	err = userauth_setup(&ua, &c->p, &c->k, c->cfg->user, sign_request,
			     &l);
	if (err)
		log_err("%s: not a user name macSSH can send", c->cfg->user);
	if (!err)
		err = run_login(&l, &ua);
	free_keys(&l);

	return err;
}

struct run {
	struct conn *c;
	const struct session_opts *o;
	struct channel ch;
	/* The host key update, after login. */
	struct hostkeys hk;
	/* What waits for stdout and stderr: our window holds both. */
	struct buf out, err;
	/* Written out, or dropped, but not yet told to the channel. */
	size_t done;
	bool start_due, started, in_eof, eof_sent;
	/* stdin is read only once poll() says so: a terminal blocks. */
	bool in_ready;
	/* stdout or stderr can no longer be written: what comes is dropped. */
	bool out_gone, err_gone;
	enum request requests[REQUESTS_MAX];
	size_t n_requests, n_replies;
};

/*
 * Signals are the process's, not the session's: the terminal and the
 * descriptors to put back when one ends us, and the pipe that wakes us
 * for SIGWINCH.
 */
static struct termios saved_tio;
static int saved_tio_fd = -1;
/* stdin, stdout and stderr where we made them non-blocking, else -1. */
static int nonblocked[STD_SLOTS] = { -1, -1, -1 };
/* What each of fatal did before the session, put back after it. */
static struct sigaction fatal_saved[ARRAY_SIZE(fatal)];
static int winch_pipe[PIPE_ENDS] = { -1, -1 };

/* What a signal handler may call as well. */
static void restore(void)
{
	if (saved_tio_fd >= 0)
		tcsetattr(saved_tio_fd, TCSADRAIN, &saved_tio);
	saved_tio_fd = -1;
	for (int i = 0; i < STD_SLOTS; i++) {
		int fd = nonblocked[i], flags;

		nonblocked[i] = -1;
		flags = fd >= 0 ? fcntl(fd, F_GETFL) : -1;
		if (flags >= 0)
			fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
	}
}

static void on_fatal(int sig)
{
	restore();
	signal(sig, SIG_DFL);
	raise(sig);
}

static void on_winch(int sig)
{
	int saved = errno;

	/* A full pipe has a wake-up waiting already. */
	if (write(winch_pipe[PIPE_WRITE], "", 1) < 0)
		errno = saved;
	errno = saved;
}

/* Raw mode, as OpenSSH's enter_raw_mode() makes it. */
static void raw_tty(int fd)
{
	struct termios t;

	if (tcgetattr(fd, &saved_tio))
		return;
	t = saved_tio;
	t.c_iflag |= IGNPAR;
	t.c_iflag &= ~(ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXANY | IXOFF);
	t.c_lflag &= ~(ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | IEXTEN);
	t.c_oflag &= ~OPOST;
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;
	if (!tcsetattr(fd, TCSADRAIN, &t))
		saved_tio_fd = fd;
}

/* A pipe that never blocks, and is closed for programs we run. */
static int make_pipe(int fds[PIPE_ENDS])
{
	if (pipe(fds))
		return -errno;
	for (int i = 0; i < PIPE_ENDS; i++) {
		if (fcntl(fds[i], F_SETFL, O_NONBLOCK) ||
		    fcntl(fds[i], F_SETFD, FD_CLOEXEC))
			return -errno;
	}

	return 0;
}

/*
 * As OpenSSH: a terminal is shared with the shell and others, so it is
 * left blocking; anything else is made non-blocking if it was not, and
 * noted in @slot of nonblocked. Descriptors may share one file: only
 * the first counts.
 */
static int nonblock(int fd, int slot)
{
	int flags;

	if (isatty(fd))
		return 0;
	flags = fcntl(fd, F_GETFL);
	if (flags < 0)
		return -errno;
	if (flags & O_NONBLOCK)
		return 0;
	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -errno;
	nonblocked[slot] = fd;

	return 0;
}

static void catch_fatal(void)
{
	struct sigaction sa = { .sa_handler = on_fatal };

	sigemptyset(&sa.sa_mask);
	for (size_t i = 0; i < ARRAY_SIZE(fatal); i++) {
		sigaction(fatal[i], NULL, &fatal_saved[i]);
		/* As OpenSSH: one our caller ignores stays ignored. */
		if (fatal_saved[i].sa_handler != SIG_IGN)
			sigaction(fatal[i], &sa, NULL);
	}
}

static void uncatch_fatal(void)
{
	for (size_t i = 0; i < ARRAY_SIZE(fatal); i++)
		sigaction(fatal[i], &fatal_saved[i], NULL);
}

static bool busy(const struct run *r)
{
	return kex_busy(&r->c->k);
}

/* Whether stdin may be read: the channel and the transport have room. */
static bool may_read(const struct run *r)
{
	const uint8_t *data;
	size_t len;

	if (r->in_eof || !r->started || busy(r) || !channel_room(&r->ch))
		return false;
	packet_out(&r->c->p, &data, &len);

	return len <= OUT_LOW;
}

/* The variables SendEnv's patterns name. */
static int send_env(struct run *r)
{
	const struct config_list *pats = &r->c->cfg->send_env;
	int err = 0;

	for (char **e = environ; !err && *e && r->n_requests < REQUESTS_MAX - 1;
	     e++) {
		const char *eq = strchr(*e, '=');
		char name[SSH_NAME_MAX + 1];
		size_t n = eq ? (size_t)(eq - *e) : 0;
		bool want = false;

		if (!n || n > SSH_NAME_MAX)
			continue;
		memcpy(name, *e, n);
		name[n] = '\0';
		for (size_t i = 0; i < pats->n && !want; i++) {
			const char *pat = pats->item[i];

			want = match_pattern(pat, strlen(pat), name, false);
		}
		if (!want)
			continue;
		err = channel_env(&r->ch, name, eq + 1);
		r->requests[r->n_requests++] = REQ_ENV;
	}

	return err;
}

/* The channel is open: a pty, the variables, the command. */
static int start(struct run *r)
{
	const struct session_opts *o = r->o;
	int err = 0;

	r->start_due = false;
	if (o->tty) {
		uint8_t modes[TTYMODES_MAX];
		struct winsize ws = { 0 };
		struct termios t;
		const char *term = getenv("TERM");
		size_t n = 0;

		if (ioctl(o->in, TIOCGWINSZ, &ws))
			memset(&ws, 0, sizeof(ws));
		if (!tcgetattr(o->in, &t))
			n = ttymodes_encode(&t, modes);
		else
			modes[n++] = 0;
		err = channel_pty(&r->ch, term ? term : "", ws.ws_col,
				  ws.ws_row, modes, n);
		r->requests[r->n_requests++] = REQ_PTY;
	}
	if (!err)
		err = send_env(r);
	if (!err && o->command)
		err = channel_exec(&r->ch, o->command);
	else if (!err)
		err = channel_shell(&r->ch);
	r->requests[r->n_requests++] = REQ_COMMAND;

	return err;
}

static int reply(struct run *r)
{
	enum request req = r->requests[r->n_replies++];
	const char *name = r->c->name;

	if (req == REQ_COMMAND && r->ch.reply_ok) {
		r->started = true;
		return 0;
	}
	if (r->ch.reply_ok)
		return 0;
	if (req == REQ_PTY) {
		log_warn("%s: no pty: the server refused it", name);
	} else if (req == REQ_ENV) {
		log_debug("%s: a variable was refused", name);
	} else {
		log_err("%s refused to run %s", name,
			r->o->command ? "the command" : "a shell");
		return channel_close(&r->ch);
	}

	return 0;
}

/* A global request, which wants a failure if a reply; and the rest. */
static int other(struct run *r, const uint8_t *pl, size_t len)
{
	const uint8_t *name;
	uint8_t type, reply = SSH_MSG_REQUEST_FAILURE;
	bool want_reply;
	size_t n;
	struct rd rd;
	int err = 0;

	rd_init(&rd, pl, len);
	if (rd_u8(&rd, &type))
		return -EBADMSG;
	/* The reply to our hostkeys-prove-00; any other is out of order. */
	if (type == SSH_MSG_REQUEST_SUCCESS || type == SSH_MSG_REQUEST_FAILURE)
		return r->c->reply_for == CONN_REPLY_PROVE ?
		       hostkeys_proved(&r->hk, r->c, pl, len) : -EPROTO;
	if (type != SSH_MSG_GLOBAL_REQUEST)
		return -EPROTO;
	if (rd_string(&rd, &name, &n) || rd_bool(&rd, &want_reply))
		return -EBADMSG;
	if (n == strlen(HOSTKEYS_ADVERT) && !memcmp(name, HOSTKEYS_ADVERT, n)) {
		err = hostkeys_offered(&r->hk, r->c, &rd);
		reply = SSH_MSG_REQUEST_SUCCESS;
	}
	if (!err && want_reply)
		err = packet_send(&r->c->p, &reply, 1);

	return err;
}

/* Data for stdout or stderr: kept until written, or dropped. */
static int keep(struct run *r, struct buf *b, bool gone)
{
	if (!gone)
		return buf_put_bytes(b, r->ch.data, r->ch.data_len);
	r->done += r->ch.data_len;

	return 0;
}

static int take(struct run *r, const uint8_t *pl, size_t len)
{
	int ev = channel_recv(&r->ch, pl, len);

	switch (ev) {
	case CHANNEL_OPENED:
		r->start_due = true;
		return 0;
	case CHANNEL_DATA:
		return keep(r, &r->out, r->out_gone);
	case CHANNEL_STDERR:
		return keep(r, &r->err, r->err_gone);
	case CHANNEL_REPLY:
		return reply(r);
	case CHANNEL_PASS:
		return other(r, pl, len);
	case CHANNEL_WAIT:
	case CHANNEL_EOF:
	case CHANNEL_EXIT:
	case CHANNEL_CLOSED:
		return 0;
	}

	return ev;
}

/*
 * Write what waits for @fd; what went is counted for the window. If it
 * cannot be written, as when its reader is gone, it is @gone: what
 * comes for it is dropped from then on, as OpenSSH drops it.
 */
static int flush(struct run *r, int fd, struct buf *b, bool *gone)
{
	const char *name = fd == r->o->out ? "stdout" : "stderr";
	ssize_t n;

	if (!b->len)
		return 0;
	n = write(fd, b->data, b->len);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return 0;
	if (n < 0) {
		/* A reader that went away is no news; a full disk is. */
		if (errno == EPIPE)
			log_debug("%s: %s", name, strerror(errno));
		else
			log_err("%s: %s", name, strerror(errno));
		*gone = true;
		n = b->len;
	}
	r->done += n;

	return buf_consume(b, n);
}

static int read_in(struct run *r)
{
	uint8_t data[CHANNEL_PACKET];
	size_t room = channel_room(&r->ch);
	ssize_t n;

	if (!r->in_ready || !may_read(r))
		return 0;
	r->in_ready = false;
	n = read(r->o->in, data, room < sizeof(data) ? room : sizeof(data));
	if (n < 0)
		return errno == EAGAIN || errno == EINTR ? 0 : -errno;
	if (n)
		return channel_send(&r->ch, data, n);
	r->in_eof = true;

	return 0;
}

static int window_changed(struct run *r)
{
	struct winsize ws;
	char drain[WINCH_DRAIN];

	while (read(winch_pipe[PIPE_READ], drain, sizeof(drain)) > 0)
		;
	if (!r->o->tty || !r->started || r->ch.state != CHANNEL_OPEN ||
	    ioctl(r->o->in, TIOCGWINSZ, &ws))
		return 0;

	return channel_window_change(&r->ch, ws.ws_col, ws.ws_row);
}

/* Our side of the session, between messages. */
static int local(struct run *r)
{
	int err = flush(r, r->o->out, &r->out, &r->out_gone);

	if (!err)
		err = flush(r, r->o->err, &r->err, &r->err_gone);
	if (err || busy(r))
		return err;
	if (r->start_due)
		err = start(r);
	/* Its output can go nowhere: the command is ended. */
	if (!err && r->out_gone && r->ch.state == CHANNEL_OPEN &&
	    !r->ch.close_sent)
		err = channel_close(&r->ch);
	if (!err && r->done && r->ch.state == CHANNEL_OPEN) {
		err = channel_consumed(&r->ch, r->done);
		r->done = 0;
	}
	if (!err)
		err = read_in(r);
	if (!err && r->in_eof && !r->eof_sent && r->ch.state == CHANNEL_OPEN) {
		r->eof_sent = true;
		err = channel_eof(&r->ch);
	}
	if (!err && kex_rekey_due(&r->c->k))
		err = kex_rekey(&r->c->k);

	return err;
}

static int loop(struct run *r)
{
	const uint8_t *pl;
	int err, timeout;
	size_t len;

	for (;;) {
		struct pollfd fds[LOCAL_FDS] = {
			[SLOT_IN] = { -1, POLLIN, 0 },
			[SLOT_OUT] = { -1, POLLOUT, 0 },
			[SLOT_ERR] = { -1, POLLOUT, 0 },
			[SLOT_WINCH] = { winch_pipe[PIPE_READ], POLLIN, 0 },
		};

		while (!(err = conn_take(r->c, &pl, &len))) {
			err = take(r, pl, len);
			if (err)
				return err;
		}
		if (err != -EAGAIN)
			return err;
		err = local(r);
		/* What may be read depends on what is still to go out. */
		if (!err)
			err = conn_flush(r->c);
		if (err)
			return err;
		/* A CLOSE held by a key exchange goes before we end. */
		if (r->ch.state == CHANNEL_DONE && !r->out.len &&
		    !r->err.len && !busy(r))
			return 0;
		if (may_read(r))
			fds[SLOT_IN].fd = r->o->in;
		if (r->out.len)
			fds[SLOT_OUT].fd = r->o->out;
		if (r->err.len)
			fds[SLOT_ERR].fd = r->o->err;
		err = conn_alive(r->c, &timeout);
		if (!err)
			err = conn_wait(r->c, fds, ARRAY_SIZE(fds), timeout);
		if (err)
			return err;
		/* An end or an error is for read() to say. */
		if (fds[SLOT_IN].revents)
			r->in_ready = true;
		if (fds[SLOT_WINCH].revents & POLLIN) {
			err = window_changed(r);
			if (err)
				return err;
		}
	}
}

/* The exit status as OpenSSH gives it, and how it ended said. */
static int status(const struct run *r)
{
	const struct channel *ch = &r->ch;

	if (ch->exited && !ch->exit_signal[0])
		return ch->exit_status & EXIT_BYTE;
	/* Ended for want of a reader, which is ours to know. */
	if (ch->exited && !r->out_gone)
		log_err("%s: the command was ended by signal %s%s%s%s",
			r->c->name, ch->exit_signal,
			ch->core_dumped ? " (core dumped)" : "",
			ch->text[0] ? ": " : "", ch->text);

	return SESSION_EXIT_ERROR;
}

int session_run(struct conn *c, const struct session_opts *o)
{
	const int std[STD_SLOTS] = {
		[SLOT_IN] = o->in, [SLOT_OUT] = o->out, [SLOT_ERR] = o->err,
	};
	struct run r = { .c = c, .o = o };
	int err, ret = SESSION_EXIT_ERROR;

	buf_init(&r.out, CHANNEL_WINDOW);
	buf_init(&r.err, CHANNEL_WINDOW);
	/* Before anything is changed that they must put back. */
	catch_fatal();
	err = make_pipe(winch_pipe);
	for (int i = 0; !err && i < STD_SLOTS; i++)
		err = nonblock(std[i], i);
	if (err) {
		log_err("cannot set up the session: %s", strerror(-err));
		goto out;
	}
	signal(SIGWINCH, on_winch);
	if (o->tty)
		raw_tty(o->in);
	err = channel_open(&r.ch, &c->p);
	if (!err)
		err = loop(&r);
	/* The terminal back first, for what is said now. */
	restore();
	signal(SIGWINCH, SIG_DFL);
	if (err == -ECONNREFUSED)
		log_err("%s would not open a session: %s", c->name, r.ch.text);
	else if (err)
		conn_explain(c, err);
	else
		ret = status(&r);
out:
	restore();
	uncatch_fatal();
	for (int i = 0; i < PIPE_ENDS; i++) {
		close(winch_pipe[i]);
		winch_pipe[i] = -1;
	}
	buf_free(&r.out);
	buf_free(&r.err);

	return ret;
}
