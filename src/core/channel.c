// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "core/channel.h"
#include "core/ssh.h"
#include "util/mem.h"

#define CHANNEL_SESSION		"session"
#define CHANNEL_DIRECT_TCPIP	"direct-tcpip"
#define CHANNEL_DIRECT_UNIX	"direct-streamlocal@openssh.com"
/* RFC 4254 section 5.2: the one kind of extended data. */
#define EXTENDED_STDERR		1
/* A DATA message: its type, the channel and the data's length. */
#define DATA_HEADER		(1 + 2 * BUF_U32_LEN)
/* What a request of ours holds besides its own fields. */
#define REQUEST_ROOM		(1 + 3 * BUF_U32_LEN + SSH_NAME_MAX + 1)
/* An open: its type, its kind and three numbers, before its own fields. */
#define OPEN_ROOM		(1 + 4 * BUF_U32_LEN + SSH_NAME_MAX)
#define EXIT_STATUS		"exit-status"
/* Our window is opened again once half of it has gone on. */
#define CHANNEL_ADJUST_AT	(CHANNEL_WINDOW / 2)
#define EXIT_SIGNAL		"exit-signal"
/* Our answer to an open, with its four numbers. */
#define ANSWER_ROOM		(1 + 4 * BUF_U32_LEN)

/* Our messages that wait for a key exchange, in the order they go. */
enum {
	DUE_OPEN = 1,
	DUE_ACCEPT = DUE_OPEN << 1,
	DUE_ADJUST = DUE_ACCEPT << 1,
	DUE_EOF = DUE_ADJUST << 1,
	DUE_CLOSE = DUE_EOF << 1,
};

/*
 * The channel types macSSH knows (RFC 4254, OpenSSH's PROTOCOL): one of
 * these the server may not open now is administratively prohibited,
 * any other unknown (RFC 4254 section 5.1).
 */
static const char *const known_kinds[] = {
	CHANNEL_SESSION, "x11", "forwarded-tcpip", CHANNEL_DIRECT_TCPIP,
	"auth-agent@openssh.com", "agent-connect",
	"forwarded-streamlocal@openssh.com", CHANNEL_DIRECT_UNIX,
	"tun@openssh.com",
};

/* Whether our own messages must wait: keys are being renewed. */
static bool waiting(const struct channels *t)
{
	return t->k && kex_busy(t->k);
}

static int fail(struct channels *t, int err)
{
	t->err = err;

	return err;
}

static int send_due(struct channel *ch);

/*
 * Send @b on @ch, after what of the channel's waited for a key
 * exchange, so that its messages keep their order.
 */
static int send_buf(struct channel *ch, struct buf *b, int err)
{
	if (!err && ch->due && !waiting(ch->tab))
		err = send_due(ch);

	if (!err)
		err = packet_send(ch->tab->p, b->data, b->len);

	buf_free(b);

	return err ? fail(ch->tab, err) : 0;
}

/* A message of @type on the server's channel, and its number. */
static int put_head(struct channel *ch, struct buf *b, uint8_t type)
{
	int err = buf_put_u8(b, type);

	if (!err)
		err = buf_put_u32(b, ch->peer_id);

	return err;
}

static int send_simple(struct channel *ch, uint8_t type)
{
	struct buf b;

	buf_init(&b, DATA_HEADER);

	return send_buf(ch, &b, put_head(ch, &b, type));
}

void channels_init(struct channels *t, struct packet *p,
		   const struct kex *k)
{
	memset(t, 0, sizeof(*t));
	t->p = p;
	t->k = k;
}

static void release(struct channel *ch)
{
	struct channels *t = ch->tab;

	if (ch->due)
		t->n_due--;

	buf_free(&ch->open_msg);
	t->slot[ch->id] = NULL;
	t->n--;
	free(ch);
}

/* Free @ch, which is done, once nothing of ours waits to be sent. */
static void release_done(struct channel *ch)
{
	if (ch->due)
		ch->dropped = true;
	else
		release(ch);
}

/* Send @bit of @ch's messages later. */
static void set_due(struct channel *ch, unsigned int bit)
{
	if (!ch->due)
		ch->tab->n_due++;

	ch->due |= bit;
}

void channels_free(struct channels *t)
{
	for (size_t i = 0; i < CHANNELS_MAX; i++) {
		if (t->slot[i])
			release(t->slot[i]);
	}
}

/* Whether @kind, @n bytes, is the name @want. */
static bool name_is(const uint8_t *s, size_t n, const char *want)
{
	return n == strlen(want) && !memcmp(s, want, n);
}

/* Where @kind is among the allowed, or -1. */
static int allowed(const struct channels *t, const uint8_t *kind, size_t n)
{
	for (size_t i = 0; i < t->n_allowed; i++) {
		if (name_is(kind, n, t->allowed[i]))
			return i;
	}

	return -1;
}

int channels_allow(struct channels *t, const char *kind, bool allow)
{
	size_t len = strlen(kind);
	int i;

	i = allowed(t, (const uint8_t *)kind, len);

	if (!len || len > SSH_NAME_MAX)
		return -EINVAL;

	if (allow && i >= 0)
		return 0;

	if (allow) {
		if (t->n_allowed == CHANNELS_KINDS_MAX)
			return -ENOSPC;

		memcpy(t->allowed[t->n_allowed++], kind, len + 1);
		return 0;
	}

	/* The last one takes its place, unless it was the last. */
	if (i >= 0 && (size_t)i != --t->n_allowed)
		memcpy(t->allowed[i], t->allowed[t->n_allowed],
		       sizeof(t->allowed[i]));

	return 0;
}

struct channel *channels_next(const struct channels *t, size_t *i)
{
	for (; *i < CHANNELS_MAX; (*i)++) {
		if (t->slot[*i])
			return t->slot[(*i)++];
	}

	return NULL;
}

/* A free place in the table for a channel of @kind. */
static int new_channel(struct channels *t, const char *kind,
		       struct channel **chp)
{
	size_t len = strlen(kind), i = 0;
	struct channel *ch;

	if (!len || len > SSH_NAME_MAX)
		return -EINVAL;

	if (t->n == CHANNELS_MAX)
		return -EMFILE;

	while (t->slot[i])
		i++;

	ch = calloc(1, sizeof(*ch));
	if (!ch)
		return -ENOMEM;

	ch->tab = t;
	ch->id = i;
	memcpy(ch->kind, kind, len);
	ch->recv_window = CHANNEL_WINDOW;
	t->slot[i] = ch;
	t->n++;
	*chp = ch;

	return 0;
}

int channel_open(struct channels *t, const char *kind, const void *extra,
		 size_t len, struct channel **chp)
{
	struct channel *ch;
	struct buf *b;
	int err;

	if (t->err)
		return t->err;

	if (len > PACKET_PAYLOAD_MAX - OPEN_ROOM)
		return -EMSGSIZE;

	err = new_channel(t, kind, &ch);
	if (err)
		return err;

	b = &ch->open_msg;
	buf_init(b, OPEN_ROOM + len);
	err = buf_put_u8(b, SSH_MSG_CHANNEL_OPEN);
	if (!err)
		err = buf_put_cstring(b, kind);

	if (!err)
		err = buf_put_u32(b, ch->id);

	if (!err)
		err = buf_put_u32(b, CHANNEL_WINDOW);

	if (!err)
		err = buf_put_u32(b, CHANNEL_PACKET);

	if (!err)
		err = buf_put_bytes(b, extra, len);

	ch->state = CHANNEL_OPENING;

	if (!err && waiting(t))
		set_due(ch, DUE_OPEN);
	else
		err = send_buf(ch, b, err);

	if (err) {
		release(ch);
		return err;
	}

	*chp = ch;

	return 0;
}

int channel_open_session(struct channels *t, struct channel **ch)
{
	return channel_open(t, CHANNEL_SESSION, NULL, 0, ch);
}

/* Where to, or a Unix socket if @port is NULL, and the client's end. */
static int open_direct(struct channels *t, const char *kind, const char *to,
		       const uint32_t *port, const char *orig,
		       uint32_t orig_port, struct channel **ch)
{
	struct buf b;
	int err;

	buf_init(&b, PACKET_PAYLOAD_MAX - OPEN_ROOM);
	err = buf_put_cstring(&b, to);
	if (!err && port)
		err = buf_put_u32(&b, *port);

	if (!err)
		err = buf_put_cstring(&b, orig);

	if (!err)
		err = buf_put_u32(&b, orig_port);

	if (!err)
		err = channel_open(t, kind, b.data, b.len, ch);

	buf_free(&b);

	return err;
}

int channel_open_direct_tcpip(struct channels *t, const char *host,
			      uint32_t port, const char *orig,
			      uint32_t orig_port, struct channel **ch)
{
	return open_direct(t, CHANNEL_DIRECT_TCPIP, host, &port, orig,
			   orig_port, ch);
}

int channel_open_direct_unix(struct channels *t, const char *path,
			     const char *orig, uint32_t orig_port,
			     struct channel **ch)
{
	return open_direct(t, CHANNEL_DIRECT_UNIX, path, NULL, orig,
			   orig_port, ch);
}

static bool usable(const struct channel *ch)
{
	return !ch->tab->err && ch->state == CHANNEL_OPEN && !ch->close_sent;
}

/*
 * Requests do not wait in the table, so one on a channel whose answer
 * to the server still waits there would go before it. EOF and CLOSE do
 * wait, behind the answer.
 */
static bool takes_requests(const struct channel *ch)
{
	return usable(ch) &&
	       !(waiting(ch->tab) && (ch->due & DUE_ACCEPT));
}

/* Why @ch cannot be used: the table's error, or a wrong state. */
static int unusable(const struct channel *ch)
{
	return ch->tab->err ? ch->tab->err : -EINVAL;
}

/* Start a request called @name, wanting a reply or not. */
static int put_request(struct channel *ch, struct buf *b, const char *name,
		       bool want_reply)
{
	int err = put_head(ch, b, SSH_MSG_CHANNEL_REQUEST);

	if (!err)
		err = buf_put_cstring(b, name);

	if (!err)
		err = buf_put_bool(b, want_reply);

	if (!err && want_reply)
		ch->replies_due++;

	return err;
}

/* The size, as pty-req and window-change carry it. */
static int put_size(struct buf *b, const struct channel_winsize *ws)
{
	int err = buf_put_u32(b, ws->cols);

	if (!err)
		err = buf_put_u32(b, ws->rows);

	if (!err)
		err = buf_put_u32(b, ws->width);

	if (!err)
		err = buf_put_u32(b, ws->height);

	return err;
}

int channel_pty(struct channel *ch, const char *term,
		const struct channel_winsize *ws, const uint8_t *modes,
		size_t modes_len)
{
	struct buf b;
	int err;

	if (!takes_requests(ch))
		return unusable(ch);

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = put_request(ch, &b, "pty-req", true);
	if (!err)
		err = buf_put_cstring(&b, term);

	if (!err)
		err = put_size(&b, ws);

	if (!err)
		err = buf_put_string(&b, modes, modes_len);

	return send_buf(ch, &b, err);
}

int channel_env(struct channel *ch, const char *name, const char *value)
{
	struct buf b;
	int err;

	if (!takes_requests(ch))
		return unusable(ch);

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = put_request(ch, &b, "env", true);
	if (!err)
		err = buf_put_cstring(&b, name);

	if (!err)
		err = buf_put_cstring(&b, value);

	return send_buf(ch, &b, err);
}

int channel_exec(struct channel *ch, const char *command)
{
	struct buf b;
	int err;

	if (!takes_requests(ch))
		return unusable(ch);

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = put_request(ch, &b, "exec", true);
	if (!err)
		err = buf_put_cstring(&b, command);

	return send_buf(ch, &b, err);
}

int channel_shell(struct channel *ch)
{
	struct buf b;

	if (!takes_requests(ch))
		return unusable(ch);

	buf_init(&b, REQUEST_ROOM);

	return send_buf(ch, &b, put_request(ch, &b, "shell", true));
}

int channel_window_change(struct channel *ch,
			  const struct channel_winsize *ws)
{
	struct buf b;
	int err;

	if (!takes_requests(ch))
		return unusable(ch);

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = put_request(ch, &b, "window-change", false);
	if (!err)
		err = put_size(&b, ws);

	return send_buf(ch, &b, err);
}

size_t channel_room(const struct channel *ch)
{
	size_t room = ch->send_window;

	if (!usable(ch) || ch->eof_sent || waiting(ch->tab))
		return 0;

	if (room > ch->send_max)
		room = ch->send_max;

	if (room > PACKET_PAYLOAD_MAX - DATA_HEADER)
		room = PACKET_PAYLOAD_MAX - DATA_HEADER;

	return room;
}

int channel_send(struct channel *ch, const void *data, size_t len)
{
	struct buf b;
	int err;

	if (ch->tab->err)
		return ch->tab->err;

	if (!len || len > channel_room(ch))
		return -EINVAL;

	buf_init(&b, DATA_HEADER + len);
	err = put_head(ch, &b, SSH_MSG_CHANNEL_DATA);
	if (!err)
		err = buf_put_string(&b, data, len);

	if (!err)
		ch->send_window -= len;

	return send_buf(ch, &b, err);
}

/* Give the server back the window that has gone on since the last. */
static int send_adjust(struct channel *ch)
{
	struct buf b;
	int err;

	buf_init(&b, DATA_HEADER);
	err = put_head(ch, &b, SSH_MSG_CHANNEL_WINDOW_ADJUST);
	if (!err)
		err = buf_put_u32(&b, ch->consumed);

	if (!err) {
		ch->recv_window += ch->consumed;
		ch->consumed = 0;
	}

	return send_buf(ch, &b, err);
}

int channel_consumed(struct channel *ch, size_t n)
{
	if (ch->tab->err)
		return ch->tab->err;

	/* No more than has come. */
	if (n > CHANNEL_WINDOW - ch->recv_window - ch->consumed)
		return -EINVAL;

	ch->consumed += n;
	if (ch->consumed < CHANNEL_ADJUST_AT || !usable(ch) || ch->eof_rcvd)
		return 0;

	if (waiting(ch->tab)) {
		set_due(ch, DUE_ADJUST);
		return 0;
	}

	return send_adjust(ch);
}

int channel_eof(struct channel *ch)
{
	if (!usable(ch) || ch->eof_sent)
		return unusable(ch);

	ch->eof_sent = true;

	if (waiting(ch->tab)) {
		set_due(ch, DUE_EOF);
		return 0;
	}

	return send_simple(ch, SSH_MSG_CHANNEL_EOF);
}

int channel_close(struct channel *ch)
{
	if (!usable(ch))
		return unusable(ch);

	ch->close_sent = true;

	if (waiting(ch->tab)) {
		set_due(ch, DUE_CLOSE);
		return 0;
	}

	return send_simple(ch, SSH_MSG_CHANNEL_CLOSE);
}

/* OPEN_FAILURE to the server's channel @sender. */
static int send_refusal(struct channels *t, uint32_t sender, uint32_t reason,
			const char *text)
{
	struct buf b;
	int err;

	buf_init(&b, PACKET_PAYLOAD_MAX);
	err = buf_put_u8(&b, SSH_MSG_CHANNEL_OPEN_FAILURE);
	if (!err)
		err = buf_put_u32(&b, sender);

	if (!err)
		err = buf_put_u32(&b, reason);

	if (!err)
		err = buf_put_cstring(&b, text);

	/* No language tag. */
	if (!err)
		err = buf_put_cstring(&b, "");

	if (!err)
		err = packet_send(t->p, b.data, b.len);

	buf_free(&b);

	return err ? fail(t, err) : 0;
}

/* OPEN_CONFIRMATION of the server's open, with our number and window. */
static int send_accept(struct channel *ch)
{
	struct buf b;
	int err;

	buf_init(&b, ANSWER_ROOM);
	err = put_head(ch, &b, SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
	if (!err)
		err = buf_put_u32(&b, ch->id);

	if (!err)
		err = buf_put_u32(&b, CHANNEL_WINDOW);

	if (!err)
		err = buf_put_u32(&b, CHANNEL_PACKET);

	return send_buf(ch, &b, err);
}

int channel_accept(struct channel *ch)
{
	if (ch->tab->err)
		return ch->tab->err;

	if (ch->state != CHANNEL_ASKED)
		return -EINVAL;

	ch->state = CHANNEL_OPEN;
	ch->open_data = NULL;
	ch->open_len = 0;

	if (waiting(ch->tab)) {
		set_due(ch, DUE_ACCEPT);
		return 0;
	}

	return send_accept(ch);
}

int channel_refuse(struct channel *ch, uint32_t reason, const char *text)
{
	uint32_t sender = ch->peer_id;
	struct channels *t = ch->tab;

	if (t->err)
		return t->err;

	if (ch->state != CHANNEL_ASKED)
		return -EINVAL;

	/* The server never had our number for it. */
	release(ch);

	return send_refusal(t, sender, reason, text);
}

int channel_free(struct channel *ch)
{
	if (ch->state == CHANNEL_DONE) {
		ch->owner = NULL;
		release_done(ch);
		return 0;
	}

	if (ch->state == CHANNEL_ASKED)
		return channel_refuse(ch, SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
				      "");

	ch->dropped = true;
	ch->owner = NULL;

	/* Being opened, it is closed once it is open. */
	if (ch->state != CHANNEL_OPEN || ch->close_sent)
		return 0;

	return channel_close(ch);
}

/* Copy @n bytes of text from the server, cut to fit @size. */
static void copy_text(char *dst, size_t size, const uint8_t *src, size_t n)
{
	if (n > size - 1)
		n = size - 1;

	memcpy(dst, src, n);
	dst[n] = '\0';
}

static bool known(const uint8_t *kind, size_t n)
{
	for (size_t i = 0; i < ARRAY_SIZE(known_kinds); i++) {
		if (name_is(kind, n, known_kinds[i]))
			return true;
	}

	return false;
}

/*
 * The server would open a channel to us: refused unless of a kind
 * allowed, and then a new channel, waiting for our answer.
 */
static int server_open(struct channels *t, struct rd *r, struct channel **chp)
{
	uint32_t sender, window, max;
	char name[SSH_NAME_MAX + 1];
	const uint8_t *kind;
	struct channel *ch;
	size_t n;
	int err;

	if (rd_string(r, &kind, &n) || rd_u32(r, &sender) ||
	    rd_u32(r, &window) || rd_u32(r, &max))
		return fail(t, -EBADMSG);

	if (allowed(t, kind, n) < 0) {
		err = send_refusal(t, sender, known(kind, n) ?
				   SSH_OPEN_ADMINISTRATIVELY_PROHIBITED :
				   SSH_OPEN_UNKNOWN_CHANNEL_TYPE, "");
		return err ? err : CHANNEL_WAIT;
	}

	/* As for ours: a channel that can carry nothing is no channel. */
	if (!max)
		return fail(t, -EBADMSG);

	memcpy(name, kind, n);
	name[n] = '\0';
	err = new_channel(t, name, &ch);
	if (err == -EMFILE) {
		err = send_refusal(t, sender, SSH_OPEN_RESOURCE_SHORTAGE, "");
		return err ? err : CHANNEL_WAIT;
	}

	if (err)
		return fail(t, err);

	ch->state = CHANNEL_ASKED;
	ch->peer_id = sender;
	ch->send_window = window;
	ch->send_max = max;
	ch->open_data = r->data + r->off;
	ch->open_len = rd_left(r);
	*chp = ch;

	return CHANNEL_OPEN_REQUEST;
}

static int opened(struct channel *ch, struct rd *r)
{
	if (rd_u32(r, &ch->peer_id) || rd_u32(r, &ch->send_window) ||
	    rd_u32(r, &ch->send_max) || rd_end(r) || !ch->send_max)
		return fail(ch->tab, -EBADMSG);

	ch->state = CHANNEL_OPEN;

	return CHANNEL_OPENED;
}

static int open_failed(struct channel *ch, struct rd *r)
{
	const uint8_t *text, *lang;
	size_t n, lang_len;

	if (rd_u32(r, &ch->open_failure) || rd_string(r, &text, &n) ||
	    rd_string(r, &lang, &lang_len) || rd_end(r))
		return fail(ch->tab, -EBADMSG);

	copy_text(ch->text, sizeof(ch->text), text, n);
	ch->state = CHANNEL_DONE;

	return CHANNEL_REFUSED;
}

static int adjust(struct channel *ch, struct rd *r)
{
	uint32_t n;

	if (rd_u32(r, &n) || rd_end(r))
		return fail(ch->tab, -EBADMSG);

	if (n > UINT32_MAX - ch->send_window)
		return fail(ch->tab, -EPROTO);

	ch->send_window += n;

	return CHANNEL_WAIT;
}

/* DATA or EXTENDED_DATA: within our window and packet size. */
static int data(struct channel *ch, struct rd *r, bool extended)
{
	uint32_t code = EXTENDED_STDERR;
	const uint8_t *p;
	size_t n;

	if ((extended && rd_u32(r, &code)) || rd_string(r, &p, &n) ||
	    rd_end(r))
		return fail(ch->tab, -EBADMSG);

	if (ch->eof_rcvd || code != EXTENDED_STDERR || n > ch->recv_window ||
	    n > CHANNEL_PACKET)
		return fail(ch->tab, -EPROTO);

	ch->recv_window -= n;
	ch->data = p;
	ch->data_len = n;

	if (!n)
		return CHANNEL_WAIT;

	return extended ? CHANNEL_STDERR : CHANNEL_DATA;
}

static int eof(struct channel *ch, struct rd *r)
{
	if (rd_end(r))
		return fail(ch->tab, -EBADMSG);

	if (ch->eof_rcvd)
		return fail(ch->tab, -EPROTO);

	ch->eof_rcvd = true;

	return CHANNEL_EOF;
}

static int closed(struct channel *ch, struct rd *r)
{
	int err = 0;

	if (rd_end(r))
		return fail(ch->tab, -EBADMSG);

	/* RFC 4254 section 5.3: a CLOSE is answered by one. */
	if (!ch->close_sent) {
		ch->close_sent = true;

		if (waiting(ch->tab))
			set_due(ch, DUE_CLOSE);
		else
			err = send_simple(ch, SSH_MSG_CHANNEL_CLOSE);

		if (err)
			return err;
	}

	ch->state = CHANNEL_DONE;

	return CHANNEL_CLOSED;
}

static int exit_signal(struct channel *ch, struct rd *r)
{
	const uint8_t *name, *text, *lang;
	size_t n, text_len, lang_len;

	if (rd_string(r, &name, &n) || rd_bool(r, &ch->core_dumped) ||
	    rd_string(r, &text, &text_len) || rd_string(r, &lang, &lang_len) ||
	    rd_end(r))
		return fail(ch->tab, -EBADMSG);

	copy_text(ch->exit_signal, sizeof(ch->exit_signal), name, n);
	copy_text(ch->text, sizeof(ch->text), text, text_len);
	ch->exited = true;

	return CHANNEL_EXIT;
}

static int request(struct channel *ch, struct rd *r)
{
	const uint8_t *name;
	bool want_reply;
	size_t n;

	if (rd_string(r, &name, &n) || rd_bool(r, &want_reply))
		return fail(ch->tab, -EBADMSG);

	if (name_is(name, n, EXIT_STATUS)) {
		if (rd_u32(r, &ch->exit_status) || rd_end(r))
			return fail(ch->tab, -EBADMSG);

		ch->exited = true;
		return CHANNEL_EXIT;
	}

	if (name_is(name, n, EXIT_SIGNAL))
		return exit_signal(ch, r);

	/*
	 * Others, such as keepalive@openssh.com, are not taken; once our
	 * CLOSE is sent, nothing more is, as OpenSSH's clientloop.c.
	 */
	if (want_reply && !ch->close_sent) {
		int err = send_simple(ch, SSH_MSG_CHANNEL_FAILURE);

		if (err)
			return err;
	}

	return CHANNEL_WAIT;
}

static int reply(struct channel *ch, struct rd *r, bool ok)
{
	if (rd_end(r))
		return fail(ch->tab, -EBADMSG);

	if (!ch->replies_due)
		return fail(ch->tab, -EPROTO);

	ch->replies_due--;
	ch->reply_ok = ok;

	return CHANNEL_REPLY;
}

/* A message for @ch, which is being opened or is open. */
static int take(struct channel *ch, uint8_t type, struct rd *r)
{
	/* The server does not have our number for it yet. */
	if (ch->state == CHANNEL_ASKED)
		return fail(ch->tab, -EPROTO);

	if (ch->state == CHANNEL_OPENING) {
		if (type == SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
			return opened(ch, r);

		if (type == SSH_MSG_CHANNEL_OPEN_FAILURE)
			return open_failed(ch, r);

		return fail(ch->tab, -EPROTO);
	}

	switch (type) {
	case SSH_MSG_CHANNEL_WINDOW_ADJUST:
		return adjust(ch, r);
	case SSH_MSG_CHANNEL_DATA:
		return data(ch, r, false);
	case SSH_MSG_CHANNEL_EXTENDED_DATA:
		return data(ch, r, true);
	case SSH_MSG_CHANNEL_EOF:
		return eof(ch, r);
	case SSH_MSG_CHANNEL_CLOSE:
		return closed(ch, r);
	case SSH_MSG_CHANNEL_REQUEST:
		return request(ch, r);
	case SSH_MSG_CHANNEL_SUCCESS:
		return reply(ch, r, true);
	case SSH_MSG_CHANNEL_FAILURE:
		return reply(ch, r, false);
	default:
		/* Another confirmation or failure of an open. */
		return fail(ch->tab, -EPROTO);
	}
}

/* What an event of a channel its caller freed comes to. */
static int dropped(struct channel *ch, int ev)
{
	int err = 0;

	if (ev == CHANNEL_OPENED)
		err = channel_close(ch);
	else if (ev == CHANNEL_REFUSED || ev == CHANNEL_CLOSED)
		release_done(ch);

	return err ? err : CHANNEL_WAIT;
}

int channels_recv(struct channels *t, const uint8_t *pl, size_t len,
		  struct channel **chp)
{
	struct channel *ch;
	uint8_t type;
	struct rd r;
	uint32_t id;
	int ev;

	*chp = NULL;

	if (t->err)
		return t->err;

	rd_init(&r, pl, len);
	if (rd_u8(&r, &type))
		return fail(t, -EBADMSG);

	if (type < SSH_MSG_CHANNEL_OPEN || type > SSH_MSG_CHANNEL_FAILURE)
		return CHANNEL_PASS;

	if (type == SSH_MSG_CHANNEL_OPEN)
		return server_open(t, &r, chp);

	if (rd_u32(&r, &id))
		return fail(t, -EBADMSG);

	if (id >= CHANNELS_MAX || !t->slot[id] ||
	    t->slot[id]->state == CHANNEL_DONE)
		return fail(t, -EPROTO);

	ch = t->slot[id];
	ev = take(ch, type, &r);
	if (ev < 0)
		return ev;

	if (ch->dropped)
		return dropped(ch, ev);

	*chp = ch;

	return ev;
}

/* Send what of @ch's waited, in the order it would have gone. */
static int send_due(struct channel *ch)
{
	unsigned int due = ch->due;
	int err = 0;

	ch->due = 0;
	ch->tab->n_due--;

	if (due & DUE_OPEN)
		err = send_buf(ch, &ch->open_msg, 0);

	if (!err && (due & DUE_ACCEPT))
		err = send_accept(ch);

	/* Unless the server has sent EOF or CLOSE since. */
	if (!err && (due & DUE_ADJUST) && ch->consumed &&
	    ch->state == CHANNEL_OPEN && !ch->eof_rcvd && !ch->close_sent)
		err = send_adjust(ch);

	if (!err && (due & DUE_EOF) && ch->state != CHANNEL_DONE)
		err = send_simple(ch, SSH_MSG_CHANNEL_EOF);

	if (!err && (due & DUE_CLOSE))
		err = send_simple(ch, SSH_MSG_CHANNEL_CLOSE);

	return err;
}

int channels_flush(struct channels *t)
{
	if (t->err)
		return t->err;

	for (size_t i = 0; t->n_due && !waiting(t) && i < CHANNELS_MAX; i++) {
		struct channel *ch = t->slot[i];
		int err;

		if (!ch || !ch->due)
			continue;

		err = send_due(ch);
		if (err)
			return err;

		if (ch->dropped && ch->state == CHANNEL_DONE)
			release(ch);
	}

	return 0;
}

bool channels_due(const struct channels *t)
{
	return t->n_due > 0;
}
