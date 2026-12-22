// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/pump.h"
#include "client/tty.h"
#include "util/log.h"

/* The descriptors polled: in, out and err. */
enum { SLOT_IN, SLOT_OUT, SLOT_ERR, SLOTS };

static bool is_socket(int fd)
{
	struct stat st;

	return fd >= 0 && !fstat(fd, &st) && S_ISSOCK(st.st_mode);
}

/* Say why output cannot be written: a full disk, not a reader gone. */
static void say_gone(const struct pump *p, const char *name, int err)
{
	enum log_level level = LOG_ERR;

	if (err == EPIPE || err == ECONNRESET)
		level = LOG_DEBUG;

	if (name)
		log_msg(level, "%s: %s", name, strerror(err));
	else
		log_msg(level, "channel %u: output: %s", p->id, strerror(err));
}

/*
 * Write what waits for @fd, a socket if @sock; what went is counted for
 * the window. If it cannot be written, as when its reader is gone, it
 * is @gone: what comes for it is dropped from then on, as OpenSSH drops
 * it.
 */
static int flush(struct pump *p, int fd, bool sock, struct buf *b,
		 bool *gone)
{
	const char *name = b == &p->err ? p->o.err_name : p->o.out_name;
	ssize_t n;

	/* A socket's reader gone must not raise SIGPIPE. */
	if (sock)
		n = send(fd, b->data, b->len, MSG_NOSIGNAL);
	else
		n = write(fd, b->data, b->len);

	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return 0;

	if (n < 0) {
		say_gone(p, name, errno);
		*gone = true;
		n = b->len;
	}

	p->done += n;

	return buf_consume(b, n);
}

static bool is_open(const struct channel *ch)
{
	return ch && ch->state == CHANNEL_OPEN && !ch->close_sent;
}

/*
 * Whether in is wanted: the channel is open, so that no input is taken
 * that could not go, and the buffer has room.
 */
static bool wants_in(const struct pump *p)
{
	return p->o.in >= 0 && !p->in_eof && p->in.len < PUMP_IN_MAX &&
	       is_open(p->ch) && !(p->in_tty && tty_asking());
}

/* Whether @b has something to write, to a terminal if @tty. */
static bool wants_out(const struct buf *b, bool tty)
{
	return b->len && !(tty && tty_asking());
}

/*
 * Read what in has, as far as the buffer has room, once poll() said it
 * may be read: a terminal blocks. An error is the end of input, as for
 * OpenSSH (channels.c, channel_handle_rfd).
 */
static int read_in(struct pump *p)
{
	size_t room = PUMP_IN_MAX - p->in.len;
	uint8_t data[PUMP_IN_MAX];
	ssize_t n;

	/* A question drops what poll() saw: it must be asked again. */
	if (p->in_tty && tty_asking())
		p->in_ready = false;

	if (!p->in_ready || !wants_in(p))
		return 0;

	p->in_ready = false;
	n = read(p->o.in, data, room);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return 0;

	if (n < 0)
		log_debug("channel %u: input: %s", p->id, strerror(errno));

	if (n <= 0) {
		p->in_eof = true;
		return 0;
	}

	return buf_put_bytes(&p->in, data, n);
}

/*
 * Send what was read, as far as the window and the room of the output
 * go: what is left waits for a window adjust, or for the output to go.
 */
static int send_in(struct pump *p)
{
	int err = 0;

	while (!err && p->started && p->in.len && loop_may_send(p->l)) {
		size_t n = p->in.len, room = channel_room(p->ch);

		if (!room)
			break;

		if (n > room)
			n = room;

		err = channel_send(p->ch, p->in.data, n);
		if (!err)
			err = buf_consume(&p->in, n);
	}

	return err;
}

/* Output, input, and the ends of both, as far as they go now. */
static int move(struct pump *p)
{
	struct channel *ch = p->ch;
	int err = 0;

	if (p->o.out >= 0 && wants_out(&p->out, p->out_tty))
		err = flush(p, p->o.out, p->out_socket, &p->out,
			    &p->out_gone);

	if (!err && p->o.err >= 0 && wants_out(&p->err, p->err_tty))
		err = flush(p, p->o.err, p->err_socket, &p->err,
			    &p->err_gone);

	if (!err && p->done && ch && ch->state == CHANNEL_OPEN) {
		err = channel_consumed(ch, p->done);
		p->done = 0;
	}

	if (!err)
		err = read_in(p);

	if (!err && is_open(ch))
		err = send_in(p);

	if (err || !is_open(ch))
		return err;

	if (p->started && p->in_eof && !p->in.len && !p->eof_sent) {
		p->eof_sent = true;
		err = channel_eof(ch);
	}

	/* The server has said all it will: so may the socket's reader. */
	if (!err && p->o.shut_out && ch->eof_rcvd && !p->out.len &&
	    !p->out_shut && p->out_socket) {
		p->out_shut = true;

		if (shutdown(p->o.out, SHUT_WR))
			log_debug("channel %u: shutdown: %s", p->id,
				  strerror(errno));
	}

	if (!err && p->o.close_if_gone && p->out_gone)
		err = channel_close(ch);
	else if (!err && p->o.close_at_end && p->eof_sent && ch->eof_rcvd &&
		 pump_drained(p))
		err = channel_close(ch);

	return err;
}

static int pump_work(struct loop *l, void *arg)
{
	struct pump *p = arg;
	int err = move(p);

	if (!err && p->holding && !p->ch && pump_drained(p)) {
		p->holding = false;
		loop_release(l);
	}

	return err;
}

/* Whether what was read may go now: send_in() left it for want of room. */
static bool may_go_on(const struct pump *p)
{
	return p->started && p->in.len && is_open(p->ch) &&
	       channel_room(p->ch) && loop_may_send(p->l);
}

static void pump_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			 size_t n, int *timeout_ms)
{
	struct pump *p = arg;

	if (wants_in(p) && !p->in_ready)
		fds[SLOT_IN] = (struct pollfd){ p->o.in, POLLIN, 0 };

	/* The output has gone since: no window adjust need come first. */
	if (may_go_on(p) || (wants_in(p) && p->in_ready))
		*timeout_ms = 0;

	if (wants_out(&p->out, p->out_tty))
		fds[SLOT_OUT] = (struct pollfd){ p->o.out, POLLOUT, 0 };

	if (wants_out(&p->err, p->err_tty))
		fds[SLOT_ERR] = (struct pollfd){ p->o.err, POLLOUT, 0 };
}

/* An end or an error of in is for read() to say; of out, for write(). */
static int pump_process(struct loop *l, void *arg, const struct pollfd *fds,
			size_t n)
{
	struct pump *p = arg;

	if (fds[SLOT_IN].revents)
		p->in_ready = true;

	return 0;
}

static const struct loop_part_ops pump_ops = {
	.work = pump_work,
	.pollfds = pump_pollfds,
	.process = pump_process,
};

int pump_init(struct pump *p, struct loop *l, struct channel *ch,
	      const struct pump_opts *o)
{
	int err;

	memset(p, 0, sizeof(*p));
	p->part.ops = &pump_ops;
	p->part.arg = p;
	p->part.nfds = SLOTS;
	p->l = l;
	p->ch = ch;
	p->id = ch->id;
	p->o = *o;
	p->out_socket = is_socket(o->out);
	p->err_socket = is_socket(o->err);
	p->in_tty = isatty(o->in);
	p->out_tty = isatty(o->out);
	p->err_tty = isatty(o->err);
	buf_init(&p->in, PUMP_IN_MAX);

	/* Our window holds what has come and is not yet written. */
	buf_init(&p->out, CHANNEL_WINDOW);
	buf_init(&p->err, CHANNEL_WINDOW);

	err = loop_add(l, &p->part);
	if (!err && o->hold) {
		p->holding = true;
		loop_hold(l);
	}

	return err;
}

void pump_fini(struct pump *p)
{
	loop_remove(p->l, &p->part);

	if (p->holding)
		loop_release(p->l);

	p->holding = false;
	buf_free(&p->in);
	buf_free(&p->out);
	buf_free(&p->err);
}

int pump_put(struct pump *p, const void *data, size_t len)
{
	return buf_put_bytes(&p->in, data, len);
}

void pump_start(struct pump *p)
{
	p->started = true;
}

/* Data for out or err: kept until written, or dropped. */
static int keep(struct pump *p, struct buf *b, int fd, bool gone)
{
	const struct channel *ch = p->ch;

	if (fd >= 0 && !gone)
		return buf_put_bytes(b, ch->data, ch->data_len);

	p->done += ch->data_len;

	return 0;
}

int pump_event(struct pump *p, int ev)
{
	if (ev == CHANNEL_DATA)
		return keep(p, &p->out, p->o.out, p->out_gone);

	if (ev == CHANNEL_STDERR)
		return keep(p, &p->err, p->o.err, p->err_gone);

	if (ev == CHANNEL_EOF && p->o.end_together)
		p->in_eof = true;

	/* Its owner may free it now, before the pump works again. */
	if (ev == CHANNEL_CLOSED || ev == CHANNEL_REFUSED)
		p->ch = NULL;

	return 0;
}

bool pump_drained(const struct pump *p)
{
	return !p->out.len && !p->err.len;
}
