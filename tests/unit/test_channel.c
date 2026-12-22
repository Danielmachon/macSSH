// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "core/channel.h"
#include "core/ssh.h"
#include "util/buf.h"
#include "util/mem.h"

#define MSG_MAX		PACKET_PAYLOAD_MAX
/* The server's number for the channel, and what it allows. */
#define PEER_ID		7
#define PEER_WINDOW	100
#define PEER_MAX	40

struct side {
	struct packet p, peer;
	struct channels t;
	struct channel *ch;
	/* The channel of the last event. */
	struct channel *last;
	/* The data of the last message, copied out. */
	uint8_t got[2 * CHANNEL_PACKET];
	size_t got_len;
};

static void setup(struct side *s)
{
	memset(s, 0, sizeof(*s));
	packet_init(&s->p);
	packet_init(&s->peer);
	s->p.send_kex_done = true;
	s->p.recv_kex_done = true;
	s->peer.send_kex_done = true;
	s->peer.recv_kex_done = true;
	channels_init(&s->t, &s->p, NULL);
}

static void teardown(struct side *s)
{
	channels_free(&s->t);
	CHECK_EQ(s->t.n, 0);
	packet_free(&s->p);
	packet_free(&s->peer);
}

/* The next message the client sent, into @b: its type, or -1. */
static int sent(struct side *s, struct buf *b)
{
	const uint8_t *data, *pl;
	size_t len;

	packet_out(&s->p, &data, &len);
	if (len) {
		CHECK_EQ(packet_feed(&s->peer, data, len), 0);
		CHECK_EQ(packet_out_done(&s->p, len), 0);
	}

	if (packet_next(&s->peer, &pl, &len))
		return -1;

	buf_init(b, MSG_MAX);
	CHECK_EQ(buf_put_bytes(b, pl, len), 0);

	return pl[0];
}

/* Skip what was sent. */
static void drain(struct side *s)
{
	struct buf b;

	while (sent(s, &b) >= 0)
		buf_free(&b);
}

static int recv_raw(struct side *s, const uint8_t *pl, size_t len)
{
	int ret = channels_recv(&s->t, pl, len, &s->last);

	if (ret == CHANNEL_DATA || ret == CHANNEL_STDERR) {
		memcpy(s->got, s->last->data, s->last->data_len);
		s->got_len = s->last->data_len;
	}

	/* So is what a server's open adds. */
	if (ret == CHANNEL_OPEN_REQUEST) {
		memcpy(s->got, s->last->open_data, s->last->open_len);
		s->got_len = s->last->open_len;
	}

	return ret;
}

/* Take @b: data points into it, so it is copied out first. */
static int recv_buf(struct side *s, struct buf *b)
{
	int ret = recv_raw(s, b->data, b->len);

	buf_free(b);

	return ret;
}

/* A message of @type for our channel @id, started in @b. */
static void msg_to(struct buf *b, uint8_t type, uint32_t id)
{
	buf_init(b, MSG_MAX);
	CHECK_EQ(buf_put_u8(b, type), 0);
	CHECK_EQ(buf_put_u32(b, id), 0);
}

/* The same for channel 0. */
static void msg(struct buf *b, uint8_t type)
{
	msg_to(b, type, 0);
}

static int recv_simple_to(struct side *s, uint8_t type, uint32_t id)
{
	struct buf b;

	msg_to(&b, type, id);

	return recv_buf(s, &b);
}

static int recv_simple(struct side *s, uint8_t type)
{
	return recv_simple_to(s, type, 0);
}

static int confirm_to(struct side *s, uint32_t id, uint32_t peer,
		      uint32_t window, uint32_t max)
{
	struct buf b;

	msg_to(&b, SSH_MSG_CHANNEL_OPEN_CONFIRMATION, id);
	CHECK_EQ(buf_put_u32(&b, peer), 0);
	CHECK_EQ(buf_put_u32(&b, window), 0);
	CHECK_EQ(buf_put_u32(&b, max), 0);

	return recv_buf(s, &b);
}

static int confirm(struct side *s, uint32_t window, uint32_t max)
{
	return confirm_to(s, 0, PEER_ID, window, max);
}

static bool string_is(struct rd *r, const char *want)
{
	const uint8_t *p;
	size_t n;

	return !rd_string(r, &p, &n) && n == strlen(want) &&
	       !memcmp(p, want, n);
}

/* Check an open of @kind sent for our channel @id, leaving its own fields. */
static struct rd check_open(struct side *s, struct buf *b, const char *kind,
			    uint32_t id)
{
	struct rd r;
	uint32_t v;

	CHECK_EQ(sent(s, b), SSH_MSG_CHANNEL_OPEN);
	rd_init(&r, b->data + 1, b->len - 1);
	CHECK(string_is(&r, kind));
	CHECK(!rd_u32(&r, &v) && v == id);
	CHECK(!rd_u32(&r, &v) && v == CHANNEL_WINDOW);
	CHECK(!rd_u32(&r, &v) && v == CHANNEL_PACKET);

	return r;
}

static void opened(struct side *s)
{
	struct buf b;
	struct rd r;

	setup(s);
	CHECK_EQ(channel_open_session(&s->t, &s->ch), 0);
	CHECK_EQ(s->ch->id, 0);
	r = check_open(s, &b, "session", 0);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	CHECK_EQ(confirm(s, PEER_WINDOW, PEER_MAX), CHANNEL_OPENED);
	CHECK(s->last == s->ch);
}

static int data(struct side *s, size_t n, bool extended, uint32_t code)
{
	static uint8_t bytes[2 * CHANNEL_PACKET];
	struct buf b;

	msg(&b, extended ? SSH_MSG_CHANNEL_EXTENDED_DATA :
			   SSH_MSG_CHANNEL_DATA);

	if (extended)
		CHECK_EQ(buf_put_u32(&b, code), 0);

	memset(bytes, 'd', n);
	CHECK_EQ(buf_put_string(&b, bytes, n), 0);

	return recv_buf(s, &b);
}

/* Check the start of a message on the server's channel. */
static struct rd check_sent(struct side *s, struct buf *b, uint8_t type)
{
	struct rd r;
	uint32_t id;

	CHECK_EQ(sent(s, b), type);
	rd_init(&r, b->data + 1, b->len - 1);
	CHECK(!rd_u32(&r, &id) && id == PEER_ID);

	return r;
}

TEST(requests)
{
	static const struct channel_winsize ws2 = { 100, 30, 0x12345678, 7 };
	static const struct channel_winsize ws = { 80, 24, 640, 384 };
	static const uint8_t modes[] = { 0x35, 0, 0, 0, 1, 0 };
	struct side s;
	struct buf b;
	struct rd r;
	uint32_t v;
	bool want;

	opened(&s);
	CHECK_EQ(channel_pty(s.ch, "xterm", &ws, modes, sizeof(modes)), 0);
	CHECK_EQ(channel_env(s.ch, "GIT_PROTOCOL", "version=2"), 0);
	CHECK_EQ(channel_exec(s.ch, "git-upload-pack 'r'"), 0);
	CHECK_EQ(channel_window_change(s.ch, &ws2), 0);
	CHECK_EQ(s.ch->replies_due, 3);

	r = check_sent(&s, &b, SSH_MSG_CHANNEL_REQUEST);
	CHECK(string_is(&r, "pty-req"));
	CHECK(!rd_bool(&r, &want) && want);
	CHECK(string_is(&r, "xterm"));
	CHECK(!rd_u32(&r, &v) && v == 80);
	CHECK(!rd_u32(&r, &v) && v == 24);
	CHECK(!rd_u32(&r, &v) && v == 640);
	CHECK(!rd_u32(&r, &v) && v == 384);
	{
		const uint8_t *m;
		size_t n;

		CHECK(!rd_string(&r, &m, &n) && n == sizeof(modes) &&
		      !memcmp(m, modes, n));
	}

	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	r = check_sent(&s, &b, SSH_MSG_CHANNEL_REQUEST);
	CHECK(string_is(&r, "env"));
	CHECK(!rd_bool(&r, &want) && want);
	CHECK(string_is(&r, "GIT_PROTOCOL"));
	CHECK(string_is(&r, "version=2"));
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	r = check_sent(&s, &b, SSH_MSG_CHANNEL_REQUEST);
	CHECK(string_is(&r, "exec"));
	CHECK(!rd_bool(&r, &want) && want);
	CHECK(string_is(&r, "git-upload-pack 'r'"));
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	r = check_sent(&s, &b, SSH_MSG_CHANNEL_REQUEST);
	CHECK(string_is(&r, "window-change"));
	CHECK(!rd_bool(&r, &want) && !want);
	CHECK(!rd_u32(&r, &v) && v == 100);
	CHECK(!rd_u32(&r, &v) && v == 30);
	CHECK(!rd_u32(&r, &v) && v == 0x12345678);
	CHECK(!rd_u32(&r, &v) && v == 7);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);

	/* The replies, in order. */
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_SUCCESS), CHANNEL_REPLY);
	CHECK(s.ch->reply_ok);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_FAILURE), CHANNEL_REPLY);
	CHECK(!s.ch->reply_ok);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_SUCCESS), CHANNEL_REPLY);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_SUCCESS), -EPROTO);
	teardown(&s);

	opened(&s);
	CHECK_EQ(channel_shell(s.ch), 0);
	r = check_sent(&s, &b, SSH_MSG_CHANNEL_REQUEST);
	CHECK(string_is(&r, "shell"));
	CHECK(!rd_bool(&r, &want) && want);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	teardown(&s);
}

TEST(sending)
{
	uint8_t bytes[PEER_MAX + 1] = { 0 };
	struct side s;
	struct buf b;
	struct rd r;

	opened(&s);
	drain(&s);
	CHECK_EQ(channel_room(s.ch), PEER_MAX);
	CHECK_EQ(channel_send(s.ch, bytes, PEER_MAX + 1), -EINVAL);
	CHECK_EQ(channel_send(s.ch, bytes, 0), -EINVAL);
	CHECK_EQ(channel_send(s.ch, bytes, PEER_MAX), 0);
	r = check_sent(&s, &b, SSH_MSG_CHANNEL_DATA);
	{
		const uint8_t *p;
		size_t n;

		CHECK(!rd_string(&r, &p, &n) && n == PEER_MAX);
	}

	buf_free(&b);
	CHECK_EQ(channel_send(s.ch, bytes, PEER_MAX), 0);

	/* 20 left of the window. */
	CHECK_EQ(channel_room(s.ch), PEER_WINDOW - 2 * PEER_MAX);
	CHECK_EQ(channel_send(s.ch, bytes, PEER_WINDOW - 2 * PEER_MAX), 0);
	CHECK_EQ(channel_room(s.ch), 0);
	msg(&b, SSH_MSG_CHANNEL_WINDOW_ADJUST);
	CHECK_EQ(buf_put_u32(&b, 1000), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	CHECK_EQ(channel_room(s.ch), PEER_MAX);

	/* After EOF, nothing. */
	CHECK_EQ(channel_eof(s.ch), 0);
	CHECK_EQ(channel_eof(s.ch), -EINVAL);
	CHECK_EQ(channel_room(s.ch), 0);
	CHECK_EQ(channel_send(s.ch, bytes, 1), -EINVAL);
	drain(&s);

	/* A window past 2^32 - 1. */
	msg(&b, SSH_MSG_CHANNEL_WINDOW_ADJUST);
	CHECK_EQ(buf_put_u32(&b, UINT32_MAX - 1000 + 1), 0);
	CHECK_EQ(recv_buf(&s, &b), -EPROTO);
	teardown(&s);

	/* A large window: our packet layer bounds it. */
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &s.ch), 0);
	CHECK_EQ(confirm(&s, UINT32_MAX, UINT32_MAX), CHANNEL_OPENED);
	CHECK(channel_room(s.ch) < PACKET_PAYLOAD_MAX);
	CHECK(channel_room(s.ch) > PACKET_PAYLOAD_MAX - 16);
	teardown(&s);
}

TEST(receiving)
{
	struct side s;
	struct buf b;
	struct rd r;
	uint32_t v;

	opened(&s);
	drain(&s);
	CHECK_EQ(data(&s, 5, false, 0), CHANNEL_DATA);
	CHECK_EQ(s.got_len, 5);
	CHECK(!memcmp(s.got, "ddddd", 5));
	CHECK_EQ(data(&s, 3, true, 1), CHANNEL_STDERR);
	CHECK_EQ(s.got_len, 3);
	CHECK_EQ(data(&s, 0, false, 0), CHANNEL_WAIT);
	CHECK_EQ(s.ch->recv_window, CHANNEL_WINDOW - 8);

	/* More taken than came. */
	CHECK_EQ(channel_consumed(s.ch, 9), -EINVAL);
	CHECK_EQ(channel_consumed(s.ch, 8), 0);
	CHECK_EQ(sent(&s, &b), -1);

	/* Fill the window; half of it gone on opens it again. */
	for (int i = 0; i < CHANNEL_WINDOW / CHANNEL_PACKET - 1; i++)
		CHECK_EQ(data(&s, CHANNEL_PACKET, false, 0), CHANNEL_DATA);

	CHECK_EQ(data(&s, CHANNEL_PACKET, false, 0), -EPROTO);
	teardown(&s);

	opened(&s);
	drain(&s);

	for (int i = 0; i < CHANNEL_WINDOW / CHANNEL_PACKET; i++)
		CHECK_EQ(data(&s, CHANNEL_PACKET, false, 0), CHANNEL_DATA);

	CHECK_EQ(s.ch->recv_window, 0);
	CHECK_EQ(channel_consumed(s.ch, CHANNEL_WINDOW / 2 - 1), 0);
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(channel_consumed(s.ch, 1), 0);
	r = check_sent(&s, &b, SSH_MSG_CHANNEL_WINDOW_ADJUST);
	CHECK(!rd_u32(&r, &v) && v == CHANNEL_WINDOW / 2);
	buf_free(&b);
	CHECK_EQ(s.ch->recv_window, CHANNEL_WINDOW / 2);
	CHECK_EQ(data(&s, CHANNEL_PACKET, false, 0), CHANNEL_DATA);

	/* Counted afresh: no adjust for one packet more. */
	CHECK_EQ(channel_consumed(s.ch, CHANNEL_PACKET), 0);
	CHECK_EQ(sent(&s, &b), -1);
	teardown(&s);

	/* Too long for one message, of another kind, or after EOF. */
	opened(&s);
	CHECK_EQ(data(&s, CHANNEL_PACKET + 1, false, 0), -EPROTO);
	teardown(&s);
	opened(&s);
	CHECK_EQ(data(&s, 1, true, 2), -EPROTO);
	teardown(&s);
	opened(&s);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), CHANNEL_EOF);
	CHECK_EQ(data(&s, 1, false, 0), -EPROTO);
	teardown(&s);
	opened(&s);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), CHANNEL_EOF);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EPROTO);
	teardown(&s);
}

TEST(exit_and_close)
{
	struct side s;
	struct buf b;

	opened(&s);
	drain(&s);
	msg(&b, SSH_MSG_CHANNEL_REQUEST);
	CHECK_EQ(buf_put_cstring(&b, "exit-status"), 0);
	CHECK_EQ(buf_put_bool(&b, false), 0);
	CHECK_EQ(buf_put_u32(&b, 3), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_EXIT);
	CHECK(s.ch->exited);
	CHECK_EQ(s.ch->exit_status, 3);
	msg(&b, SSH_MSG_CHANNEL_REQUEST);
	CHECK_EQ(buf_put_cstring(&b, "exit-signal"), 0);
	CHECK_EQ(buf_put_bool(&b, false), 0);
	CHECK_EQ(buf_put_cstring(&b, "TERM"), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(buf_put_cstring(&b, "ended\x1b"), 0);
	CHECK_EQ(buf_put_cstring(&b, ""), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_EXIT);
	CHECK(!strcmp(s.ch->exit_signal, "TERM"));
	CHECK(s.ch->core_dumped);
	CHECK(!strcmp(s.ch->text, "ended\x1b"));

	/* Requests not taken get a failure if they want a reply. */
	msg(&b, SSH_MSG_CHANNEL_REQUEST);
	CHECK_EQ(buf_put_cstring(&b, "keepalive@openssh.com"), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	check_sent(&s, &b, SSH_MSG_CHANNEL_FAILURE);
	buf_free(&b);
	msg(&b, SSH_MSG_CHANNEL_REQUEST);
	CHECK_EQ(buf_put_cstring(&b, "eow@openssh.com"), 0);
	CHECK_EQ(buf_put_bool(&b, false), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	CHECK_EQ(sent(&s, &b), -1);

	/* The server closes; we answer, once. */
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	check_sent(&s, &b, SSH_MSG_CHANNEL_CLOSE);
	buf_free(&b);
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(channel_close(s.ch), -EINVAL);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EPROTO);
	teardown(&s);

	/* We close first: no second CLOSE. */
	opened(&s);
	drain(&s);
	CHECK_EQ(channel_close(s.ch), 0);
	check_sent(&s, &b, SSH_MSG_CHANNEL_CLOSE);
	buf_free(&b);
	CHECK_EQ(channel_exec(s.ch, "x"), -EINVAL);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	CHECK_EQ(sent(&s, &b), -1);
	teardown(&s);
}

TEST(opening)
{
	static const struct channel_winsize ws = { 1, 1, 0, 0 };
	struct side s;
	struct buf b;
	struct rd r;
	uint32_t v;

	/* Its words are cut. */
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &s.ch), 0);
	msg(&b, SSH_MSG_CHANNEL_OPEN_FAILURE);
	CHECK_EQ(buf_put_u32(&b, 4), 0);
	{
		char text[2 * CHANNEL_TEXT_MAX];

		memset(text, 't', sizeof(text) - 1);
		text[sizeof(text) - 1] = '\0';
		CHECK_EQ(buf_put_cstring(&b, text), 0);
	}

	CHECK_EQ(buf_put_cstring(&b, ""), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_REFUSED);
	CHECK_EQ(strlen(s.ch->text), CHANNEL_TEXT_MAX);
	teardown(&s);

	/* Refused, with the server's words. */
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &s.ch), 0);
	msg(&b, SSH_MSG_CHANNEL_OPEN_FAILURE);
	CHECK_EQ(buf_put_u32(&b, 4), 0);
	CHECK_EQ(buf_put_cstring(&b, "no sessions"), 0);
	CHECK_EQ(buf_put_cstring(&b, ""), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_REFUSED);
	CHECK_EQ(s.ch->open_failure, 4);
	CHECK(!strcmp(s.ch->text, "no sessions"));
	CHECK_EQ(s.ch->state, CHANNEL_DONE);
	CHECK_EQ(channel_exec(s.ch, "x"), -EINVAL);
	teardown(&s);

	/* Out of order, for another channel, or malformed. */
	setup(&s);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EPROTO);
	teardown(&s);
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &s.ch), 0);
	CHECK_EQ(data(&s, 1, false, 0), -EPROTO);
	teardown(&s);
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &s.ch), 0);
	CHECK_EQ(confirm(&s, 1, 0), -EBADMSG);
	teardown(&s);
	opened(&s);
	CHECK_EQ(confirm(&s, 1, 1), -EPROTO);
	teardown(&s);
	opened(&s);
	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_EOF), 0);
	CHECK_EQ(buf_put_u32(&b, 1), 0);
	CHECK_EQ(recv_buf(&s, &b), -EPROTO);
	teardown(&s);
	opened(&s);
	msg(&b, SSH_MSG_CHANNEL_EOF);
	CHECK_EQ(buf_put_u8(&b, 0), 0);
	CHECK_EQ(recv_buf(&s, &b), -EBADMSG);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EBADMSG);
	teardown(&s);

	/* No channel number; the error stays. */
	opened(&s);
	CHECK_EQ(recv_raw(&s, (const uint8_t *)"\x60", 1), -EBADMSG);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EBADMSG);
	teardown(&s);

	/* After an error, nothing more goes out. */
	opened(&s);
	drain(&s);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_SUCCESS), -EPROTO);
	CHECK_EQ(channel_window_change(s.ch, &ws), -EPROTO);
	CHECK_EQ(channel_room(s.ch), 0);
	CHECK_EQ(sent(&s, &b), -1);
	teardown(&s);

	/* The server would open one to us, not allowed: refused. */
	opened(&s);
	drain(&s);
	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_OPEN), 0);
	CHECK_EQ(buf_put_cstring(&b, "x11"), 0);
	CHECK_EQ(buf_put_u32(&b, 5), 0);
	CHECK_EQ(buf_put_u32(&b, 1000), 0);
	CHECK_EQ(buf_put_u32(&b, 1000), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_OPEN_FAILURE);
	rd_init(&r, b.data + 1, b.len - 1);
	CHECK(!rd_u32(&r, &v) && v == 5);
	CHECK(!rd_u32(&r, &v) && v == 1);
	buf_free(&b);

	/* Others are the caller's. */
	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_GLOBAL_REQUEST), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_PASS);
	CHECK_EQ(recv_raw(&s, (const uint8_t *)"\x65", 1),
		 CHANNEL_PASS);
	CHECK_EQ(recv_raw(&s, (const uint8_t *)"", 0), -EBADMSG);
	teardown(&s);
}

/*
 * Each message the channel takes, whole, cut short anywhere after its
 * type or with a byte too many: whole it is taken, else -EBADMSG.
 */
TEST(malformed)
{
	enum { OPENING, OPEN, ASKED };
	static const struct {
		const char *hex;	/* the message, type first */
		int state;
		size_t read;		/* bytes looked at, if not all */
		int whole;		/* what it gives if taken, if < 0 */
	} msgs[] = {
		/* OPEN_CONFIRMATION: server's id, window, packet size. */
		{ .hex = "5b 00000000 00000007 00000064 00000028" },
		/* OPEN_FAILURE: reason, description, language. */
		{ .hex = "5c 00000000 00000001 00000001 78 00000000" },
		/* WINDOW_ADJUST, DATA, EXTENDED_DATA (stderr). */
		{ .hex = "5d 00000000 00000010", .state = OPEN },
		{ .hex = "5e 00000000 00000001 64", .state = OPEN },
		{ .hex = "5f 00000000 00000001 00000001 64", .state = OPEN },
		/* exit-status and exit-signal, no reply wanted. */
		{ .hex = "62 00000000 0000000b 657869742d737461747573 00"
			 " 00000000", .state = OPEN },
		{ .hex = "62 00000000 0000000b 657869742d7369676e616c 00"
			 " 00000004 5445524d 00 00000000 00000000",
		  .state = OPEN },
		/* Replies to our exec. */
		{ .hex = "63 00000000", .state = ASKED },
		{ .hex = "64 00000000", .state = ASKED },
		/*
		 * From the server: refused once its four fields are read;
		 * what follows them is its kind's.
		 */
		{ .hex = "5a 00000003 783131 00000005 000003e8 000003e8",
		  .state = OPEN, .read = 20 },
	};

	for (size_t m = 0; m < ARRAY_SIZE(msgs); m++) {
		size_t len, read, h = 0;
		uint8_t pl[MSG_MAX];
		char hex[MSG_MAX];

		for (const char *c = msgs[m].hex; *c; c++)
			if (*c != ' ')
				hex[h++] = *c;

		hex[h] = '\0';
		len = test_hex(hex, pl, sizeof(pl) - 1);
		read = msgs[m].read ? msgs[m].read : len;

		/* Cut short, whole, with a zero byte more. */
		for (size_t n = 1; n <= len + 1; n++) {
			struct side s;
			int ret, want;
			bool taken;

			if (msgs[m].state == OPENING) {
				setup(&s);
				CHECK_EQ(channel_open_session(&s.t, &s.ch), 0);
			} else {
				opened(&s);

				if (msgs[m].state == ASKED)
					CHECK_EQ(channel_exec(s.ch, "x"), 0);

				drain(&s);
			}

			pl[len] = 0;
			ret = recv_raw(&s, pl, n);
			taken = msgs[m].read ? n >= read : n == len;
			want = taken ? msgs[m].whole : -EBADMSG;
			if (want < 0 ? ret != want : ret < 0) {
				fprintf(stderr, "message %zu, %zu bytes: %d\n",
					m, n, ret);
				CHECK(0);
			}

			teardown(&s);
		}
	}
}

/* To a Unix socket at the server: its path, and two reserved fields. */
TEST(open_unix)
{
	struct channel *ch;
	struct side s;
	struct buf b;
	struct rd r;
	uint32_t v;

	setup(&s);
	CHECK_EQ(channel_open_direct_unix(&s.t, "/run/x", CHANNEL_NO_ORIGIN,
					  CHANNEL_NO_ORIGIN_PORT, &ch), 0);
	r = check_open(&s, &b, "direct-streamlocal@openssh.com", 0);
	CHECK(string_is(&r, "/run/x"));
	CHECK(string_is(&r, "127.0.0.1"));
	CHECK(!rd_u32(&r, &v) && v == 65535);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	teardown(&s);
}

/* Several channels at once, each with its own numbers and window. */
TEST(table)
{
	struct channel *ch[3], *c;
	struct side s;
	struct buf b;
	size_t i = 0;
	struct rd r;
	uint32_t v;

	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &ch[0]), 0);
	CHECK_EQ(channel_open_direct_tcpip(&s.t, "example.org", 22,
					   "127.0.0.1", 65535, &ch[1]), 0);
	CHECK_EQ(channel_open(&s.t, "x@example.org", "\x01\x02", 2, &ch[2]),
		 0);

	for (int k = 0; k < 3; k++) {
		CHECK_EQ(ch[k]->id, (uint32_t)k);
		CHECK_EQ(ch[k]->state, CHANNEL_OPENING);
	}

	CHECK(!strcmp(ch[1]->kind, "direct-tcpip"));
	CHECK_EQ(s.t.n, 3);
	r = check_open(&s, &b, "session", 0);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);

	/* RFC 4254 section 7.2: host, port, originator and its port. */
	r = check_open(&s, &b, "direct-tcpip", 1);
	CHECK(string_is(&r, "example.org"));
	CHECK(!rd_u32(&r, &v) && v == 22);
	CHECK(string_is(&r, "127.0.0.1"));
	CHECK(!rd_u32(&r, &v) && v == 65535);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	r = check_open(&s, &b, "x@example.org", 2);
	CHECK(rd_left(&r) == 2 && !memcmp(r.data + r.off, "\x01\x02", 2));
	buf_free(&b);

	/* Confirmed out of order; each event names its channel. */
	CHECK_EQ(confirm_to(&s, 2, 30, 10, 10), CHANNEL_OPENED);
	CHECK(s.last == ch[2]);
	CHECK_EQ(confirm_to(&s, 0, 10, 10, 10), CHANNEL_OPENED);
	CHECK(s.last == ch[0]);
	msg_to(&b, SSH_MSG_CHANNEL_OPEN_FAILURE, 1);
	CHECK_EQ(buf_put_u32(&b, 2), 0);
	CHECK_EQ(buf_put_cstring(&b, "connect failed"), 0);
	CHECK_EQ(buf_put_cstring(&b, ""), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_REFUSED);
	CHECK(s.last == ch[1]);
	CHECK_EQ(ch[1]->open_failure, 2);
	CHECK(!strcmp(ch[1]->text, "connect failed"));
	CHECK_EQ(channel_free(ch[1]), 0);
	CHECK_EQ(s.t.n, 2);

	/* Data to each, and from each with its own peer number. */
	msg_to(&b, SSH_MSG_CHANNEL_DATA, 2);
	CHECK_EQ(buf_put_string(&b, "two", 3), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_DATA);
	CHECK(s.last == ch[2] && s.got_len == 3);
	CHECK_EQ(ch[2]->recv_window, CHANNEL_WINDOW - 3);
	CHECK_EQ(ch[0]->recv_window, CHANNEL_WINDOW);
	CHECK_EQ(channel_send(ch[0], "a", 1), 0);
	CHECK_EQ(channel_send(ch[2], "bc", 2), 0);
	CHECK_EQ(ch[0]->send_window, 9);
	CHECK_EQ(ch[2]->send_window, 8);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_DATA);
	CHECK_EQ(buf_load_u32(b.data + 1), 10);
	buf_free(&b);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_DATA);
	CHECK_EQ(buf_load_u32(b.data + 1), 30);
	buf_free(&b);

	/* The channels in use, in order. */
	CHECK(channels_next(&s.t, &i) == ch[0]);
	c = channels_next(&s.t, &i);
	CHECK(c == ch[2]);
	CHECK(!channels_next(&s.t, &i));

	/* A number not in use, or past the table, ends it. */
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_EOF, 1), -EPROTO);
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_EOF, 0), -EPROTO);
	CHECK_EQ(channel_open_session(&s.t, &c), -EPROTO);
	teardown(&s);
	setup(&s);
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_EOF, CHANNELS_MAX),
		 -EPROTO);
	teardown(&s);
	setup(&s);
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_DATA, UINT32_MAX),
		 -EPROTO);
	teardown(&s);

	/* Past the table, though its first place is in use. */
	opened(&s);
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_EOF, CHANNELS_MAX),
		 -EPROTO);
	teardown(&s);

	/* Names that cannot be a channel type. */
	setup(&s);
	CHECK_EQ(channel_open(&s.t, "", NULL, 0, &c), -EINVAL);
	{
		char name[SSH_NAME_MAX + 2];

		memset(name, 'n', sizeof(name) - 1);
		name[sizeof(name) - 1] = '\0';
		CHECK_EQ(channel_open(&s.t, name, NULL, 0, &c), -EINVAL);
		name[SSH_NAME_MAX] = '\0';
		CHECK_EQ(channel_open(&s.t, name, NULL, 0, &c), 0);
	}

	CHECK_EQ(channel_open(&s.t, "big", NULL, PACKET_PAYLOAD_MAX, &c),
		 -EMSGSIZE);
	CHECK_EQ(s.t.n, 1);
	CHECK_EQ(s.t.err, 0);
	teardown(&s);
}

/* A number is used again only once both sides have sent CLOSE. */
TEST(reuse)
{
	struct channel *a, *c, *d;
	struct side s;
	struct buf b;

	opened(&s);
	a = s.ch;
	drain(&s);
	CHECK_EQ(channel_close(a), 0);
	CHECK_EQ(channel_open_session(&s.t, &c), 0);
	CHECK_EQ(c->id, 1);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	CHECK(s.last == a);
	CHECK_EQ(a->state, CHANNEL_DONE);

	/* Not freed yet: still taken, but nothing may come for it. */
	CHECK_EQ(channel_open_session(&s.t, &d), 0);
	CHECK_EQ(d->id, 2);
	CHECK_EQ(channel_free(a), 0);
	CHECK_EQ(channel_open_session(&s.t, &d), 0);
	CHECK_EQ(d->id, 0);
	CHECK_EQ(s.t.n, 3);
	teardown(&s);

	/* The server closes first; we answer, then it is free. */
	opened(&s);
	drain(&s);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_CLOSE);
	buf_free(&b);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_DATA), -EPROTO);
	teardown(&s);
}

/* Every place taken: no more until one is free. */
TEST(full)
{
	struct channel *ch[CHANNELS_MAX], *c;
	struct side s;

	setup(&s);

	for (size_t i = 0; i < CHANNELS_MAX; i++) {
		CHECK_EQ(channel_open_session(&s.t, &ch[i]), 0);
		drain(&s);
	}

	CHECK_EQ(s.t.n, CHANNELS_MAX);
	CHECK_EQ(channel_open_session(&s.t, &c), -EMFILE);
	CHECK_EQ(s.t.err, 0);
	CHECK_EQ(confirm_to(&s, 500, 1, 1, 1), CHANNEL_OPENED);
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_CLOSE, 500),
		 CHANNEL_CLOSED);
	CHECK_EQ(channel_free(ch[500]), 0);
	CHECK_EQ(channel_open_session(&s.t, &c), 0);
	CHECK_EQ(c->id, 500);
	CHECK_EQ(channel_open_session(&s.t, &c), -EMFILE);
	teardown(&s);
}

/* Freed by the caller early: closed, its events dropped, then freed. */
TEST(dropped)
{
	struct channel *c;
	struct side s;
	struct buf b;

	opened(&s);
	drain(&s);
	CHECK_EQ(channel_free(s.ch), 0);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_CLOSE);
	buf_free(&b);
	msg(&b, SSH_MSG_CHANNEL_DATA);
	CHECK_EQ(buf_put_string(&b, "late", 4), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	CHECK(!s.last);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), CHANNEL_WAIT);
	CHECK_EQ(s.t.n, 1);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_WAIT);
	CHECK_EQ(s.t.n, 0);
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EPROTO);
	teardown(&s);

	/* While being opened: closed once it is open. */
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &c), 0);
	drain(&s);
	CHECK_EQ(channel_free(c), 0);
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(confirm(&s, 10, 10), CHANNEL_WAIT);
	CHECK(!s.last);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_CLOSE);
	CHECK_EQ(buf_load_u32(b.data + 1), PEER_ID);
	buf_free(&b);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_WAIT);
	CHECK_EQ(s.t.n, 0);
	teardown(&s);

	/* Or refused, and so gone. */
	setup(&s);
	CHECK_EQ(channel_open_session(&s.t, &c), 0);
	drain(&s);
	CHECK_EQ(channel_free(c), 0);
	msg(&b, SSH_MSG_CHANNEL_OPEN_FAILURE);
	CHECK_EQ(buf_put_u32(&b, 4), 0);
	CHECK_EQ(buf_put_cstring(&b, ""), 0);
	CHECK_EQ(buf_put_cstring(&b, ""), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	CHECK_EQ(s.t.n, 0);
	CHECK_EQ(sent(&s, &b), -1);
	teardown(&s);

	/* Closed by both already: freed at once. */
	opened(&s);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	CHECK_EQ(channel_free(s.ch), 0);
	CHECK_EQ(s.t.n, 0);
	teardown(&s);

	/* After our CLOSE, a request wanting a reply gets none. */
	opened(&s);
	drain(&s);
	CHECK_EQ(channel_close(s.ch), 0);
	drain(&s);
	msg(&b, SSH_MSG_CHANNEL_REQUEST);
	CHECK_EQ(buf_put_cstring(&b, "keepalive@openssh.com"), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_WAIT);
	CHECK_EQ(sent(&s, &b), -1);
	teardown(&s);
}

/* The server's open of @kind, for its channel @sender, with @extra. */
static int server_open(struct side *s, const char *kind, uint32_t sender,
		       uint32_t max, const char *extra)
{
	struct buf b;

	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_OPEN), 0);
	CHECK_EQ(buf_put_cstring(&b, kind), 0);
	CHECK_EQ(buf_put_u32(&b, sender), 0);
	CHECK_EQ(buf_put_u32(&b, PEER_WINDOW), 0);
	CHECK_EQ(buf_put_u32(&b, max), 0);
	CHECK_EQ(buf_put_bytes(&b, extra, strlen(extra)), 0);

	return recv_buf(s, &b);
}

/* The refusal sent for the server's channel @sender: its reason. */
static uint32_t refusal(struct side *s, uint32_t sender, const char *text)
{
	uint32_t v, reason = 0;
	struct buf b;
	struct rd r;

	CHECK_EQ(sent(s, &b), SSH_MSG_CHANNEL_OPEN_FAILURE);
	rd_init(&r, b.data + 1, b.len - 1);
	CHECK(!rd_u32(&r, &v) && v == sender);
	CHECK(!rd_u32(&r, &reason));
	CHECK(string_is(&r, text));
	CHECK(string_is(&r, ""));
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);

	return reason;
}

/* Opens by the server: only of kinds allowed, answered now or later. */
TEST(server_opens)
{
	static const char *const known[] = {
		"session", "x11", "forwarded-tcpip", "direct-tcpip",
		"auth-agent@openssh.com", "agent-connect",
		"forwarded-streamlocal@openssh.com",
		"direct-streamlocal@openssh.com", "tun@openssh.com",
	};
	struct channel *a, *c, *d;
	struct side s;
	struct buf b;
	struct rd r;
	uint32_t v;

	/* Not allowed: 1 for a kind macSSH knows, 3 for another. */
	setup(&s);
	CHECK_EQ(server_open(&s, "x11", 5, 10, ""), CHANNEL_WAIT);
	CHECK(!s.last);
	CHECK_EQ(refusal(&s, 5, ""), SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
	CHECK_EQ(server_open(&s, "session", 6, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 6, ""), SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
	CHECK_EQ(server_open(&s, "direct-tcpip", 7, 10, "\x00"), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 7, ""), SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
	CHECK_EQ(server_open(&s, "x12", 8, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 8, ""), SSH_OPEN_UNKNOWN_CHANNEL_TYPE);

	/* Every kind macSSH knows. */
	for (size_t i = 0; i < ARRAY_SIZE(known); i++) {
		CHECK_EQ(server_open(&s, known[i], 20 + i, 10, ""),
			 CHANNEL_WAIT);
		CHECK_EQ(refusal(&s, 20 + i, ""),
			 SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
	}

	CHECK_EQ(server_open(&s, "", 9, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 9, ""), SSH_OPEN_UNKNOWN_CHANNEL_TYPE);
	CHECK_EQ(s.t.n, 0);

	/* Allowed: an event with the new channel, taken now. */
	CHECK_EQ(channels_allow(&s.t, "forwarded-tcpip", true), 0);
	CHECK_EQ(channels_allow(&s.t, "forwarded-tcpip", true), 0);
	CHECK_EQ(s.t.n_allowed, 1);
	CHECK_EQ(server_open(&s, "forwarded-tcpip", 11, 33, "addr"),
		 CHANNEL_OPEN_REQUEST);
	a = s.last;
	CHECK(a && a->state == CHANNEL_ASKED);
	CHECK(!strcmp(a->kind, "forwarded-tcpip"));
	CHECK_EQ(a->peer_id, 11);
	CHECK_EQ(a->send_window, PEER_WINDOW);
	CHECK_EQ(a->send_max, 33);
	CHECK_EQ(a->open_len, 4);
	CHECK(s.got_len == 4 && !memcmp(s.got, "addr", 4));
	CHECK_EQ(channel_room(a), 0);
	CHECK_EQ(channel_send(a, "x", 1), -EINVAL);
	CHECK_EQ(sent(&s, &b), -1);

	/* Nothing may come for it before our answer. */
	CHECK_EQ(channel_accept(a), 0);
	CHECK_EQ(a->state, CHANNEL_OPEN);
	CHECK(!a->open_data);
	CHECK_EQ(sent(&s, &b), SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
	rd_init(&r, b.data + 1, b.len - 1);
	CHECK(!rd_u32(&r, &v) && v == 11);
	CHECK(!rd_u32(&r, &v) && v == a->id);
	CHECK(!rd_u32(&r, &v) && v == CHANNEL_WINDOW);
	CHECK(!rd_u32(&r, &v) && v == CHANNEL_PACKET);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	CHECK_EQ(channel_accept(a), -EINVAL);
	CHECK_EQ(channel_refuse(a, 1, ""), -EINVAL);
	CHECK_EQ(channel_room(a), 33);
	msg_to(&b, SSH_MSG_CHANNEL_DATA, a->id);
	CHECK_EQ(buf_put_string(&b, "hi", 2), 0);
	CHECK_EQ(recv_buf(&s, &b), CHANNEL_DATA);
	CHECK(s.last == a);

	/* Two more, answered later, the second first. */
	CHECK_EQ(server_open(&s, "forwarded-tcpip", 12, 10, ""),
		 CHANNEL_OPEN_REQUEST);
	c = s.last;
	CHECK_EQ(server_open(&s, "forwarded-tcpip", 13, 10, ""),
		 CHANNEL_OPEN_REQUEST);
	d = s.last;
	CHECK_EQ(s.t.n, 3);
	CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_SUCCESS, c->id), -EPROTO);
	teardown(&s);

	/* Nothing may come for one before our answer: data, adjust, CLOSE. */
	for (int m = 0; m < 3; m++) {
		static const uint8_t types[] = {
			SSH_MSG_CHANNEL_DATA, SSH_MSG_CHANNEL_WINDOW_ADJUST,
			SSH_MSG_CHANNEL_CLOSE,
		};

		setup(&s);
		CHECK_EQ(channels_allow(&s.t, "x11", true), 0);
		CHECK_EQ(server_open(&s, "x11", 12, 10, ""),
			 CHANNEL_OPEN_REQUEST);
		msg_to(&b, types[m], s.last->id);

		if (types[m] == SSH_MSG_CHANNEL_DATA)
			CHECK_EQ(buf_put_string(&b, "x", 1), 0);

		if (types[m] == SSH_MSG_CHANNEL_WINDOW_ADJUST)
			CHECK_EQ(buf_put_u32(&b, 1), 0);

		CHECK_EQ(recv_buf(&s, &b), -EPROTO);
		teardown(&s);
	}

	setup(&s);
	CHECK_EQ(channels_allow(&s.t, "x11", true), 0);
	CHECK_EQ(server_open(&s, "x11", 12, 10, ""), CHANNEL_OPEN_REQUEST);
	c = s.last;
	CHECK_EQ(server_open(&s, "x11", 13, 10, ""), CHANNEL_OPEN_REQUEST);
	d = s.last;
	CHECK_EQ(channel_refuse(d, SSH_OPEN_CONNECT_FAILED, "no display"), 0);
	CHECK_EQ(refusal(&s, 13, "no display"), SSH_OPEN_CONNECT_FAILED);
	CHECK_EQ(s.t.n, 1);
	CHECK_EQ(channel_accept(c), 0);
	drain(&s);

	/* Freed unanswered: refused. */
	CHECK_EQ(server_open(&s, "x11", 14, 10, ""), CHANNEL_OPEN_REQUEST);
	CHECK_EQ(channel_free(s.last), 0);
	CHECK_EQ(refusal(&s, 14, ""), SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
	CHECK_EQ(s.t.n, 1);

	/* No longer allowed: refused again. */
	CHECK_EQ(channels_allow(&s.t, "x11", false), 0);
	CHECK_EQ(channels_allow(&s.t, "x11", false), 0);
	CHECK_EQ(s.t.n_allowed, 0);
	CHECK_EQ(server_open(&s, "x11", 15, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 15, ""), SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);

	/* One that can carry nothing ends it. */
	CHECK_EQ(channels_allow(&s.t, "x11", true), 0);
	CHECK_EQ(server_open(&s, "x11", 16, 0, ""), -EBADMSG);
	teardown(&s);

	/* The table full: a shortage. */
	setup(&s);
	CHECK_EQ(channels_allow(&s.t, "x11", true), 0);

	for (size_t i = 0; i < CHANNELS_MAX; i++) {
		CHECK_EQ(server_open(&s, "x11", i, 10, ""),
			 CHANNEL_OPEN_REQUEST);
		CHECK_EQ(channel_accept(s.last), 0);
		drain(&s);
	}

	CHECK_EQ(server_open(&s, "x11", 9999, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 9999, ""), SSH_OPEN_RESOURCE_SHORTAGE);
	CHECK_EQ(channel_open_session(&s.t, &c), -EMFILE);
	CHECK_EQ(s.t.err, 0);
	teardown(&s);

	/* At most CHANNELS_KINDS_MAX kinds, of names that can be kinds. */
	setup(&s);

	for (int i = 0; i < CHANNELS_KINDS_MAX; i++) {
		char kind[] = "k0";

		kind[1] += i;
		CHECK_EQ(channels_allow(&s.t, kind, true), 0);
	}

	CHECK_EQ(channels_allow(&s.t, "more", true), -ENOSPC);
	CHECK_EQ(channels_allow(&s.t, "k0", true), 0);
	CHECK_EQ(channels_allow(&s.t, "k3", false), 0);
	CHECK_EQ(channels_allow(&s.t, "more", true), 0);
	CHECK_EQ(server_open(&s, "k3", 1, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 1, ""), SSH_OPEN_UNKNOWN_CHANNEL_TYPE);
	CHECK_EQ(server_open(&s, "k7", 2, 10, ""), CHANNEL_OPEN_REQUEST);
	CHECK_EQ(server_open(&s, "more", 3, 10, ""), CHANNEL_OPEN_REQUEST);
	CHECK_EQ(channels_allow(&s.t, "", true), -EINVAL);
	{
		char name[SSH_NAME_MAX + 2];

		memset(name, 'k', sizeof(name) - 1);
		name[sizeof(name) - 1] = '\0';
		CHECK_EQ(channels_allow(&s.t, name, true), -EINVAL);
	}

	/* Taking out the last one, and then the only one. */
	CHECK_EQ(channels_allow(&s.t, "more", false), 0);
	CHECK_EQ(s.t.n_allowed, CHANNELS_KINDS_MAX - 1);
	CHECK(!strcmp(s.t.allowed[3], "k7"));
	CHECK(!strcmp(s.t.allowed[CHANNELS_KINDS_MAX - 2], "k6"));
	teardown(&s);
	setup(&s);
	CHECK_EQ(channels_allow(&s.t, "x11", true), 0);
	CHECK_EQ(channels_allow(&s.t, "x11", false), 0);
	CHECK_EQ(s.t.n_allowed, 0);
	CHECK_EQ(server_open(&s, "x11", 1, 10, ""), CHANNEL_WAIT);
	CHECK_EQ(refusal(&s, 1, ""), SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
	teardown(&s);
}

/* The type of each message the client sent, in order, up to @max. */
static size_t sent_types(struct side *s, uint8_t *types, uint32_t *ids,
			 size_t max)
{
	struct buf b;
	size_t n = 0;
	int type;

	while (n < max && (type = sent(s, &b)) >= 0) {
		types[n] = type;
		ids[n++] = b.len > BUF_U32_LEN ? buf_load_u32(b.data + 1) : 0;
		buf_free(&b);
	}

	return n;
}

/*
 * While keys are renewed, no data goes and our messages wait in the
 * table, however many channels there are; then they go, in order.
 */
TEST(rekey)
{
	static uint8_t types[4 * CHANNELS_MAX];
	static uint32_t ids[4 * CHANNELS_MAX];
	struct channel *a, *b2, *x, *c;
	struct side s;
	struct kex k;
	struct buf b;
	size_t n;

	memset(&k, 0, sizeof(k));
	k.done = 1;
	opened(&s);
	s.t.k = &k;
	a = s.ch;
	drain(&s);
	CHECK_EQ(channels_allow(&s.t, "x11", true), 0);

	for (int i = 0; i < CHANNEL_WINDOW / CHANNEL_PACKET; i++) {
		msg(&b, SSH_MSG_CHANNEL_DATA);
		CHECK_EQ(buf_put_u32(&b, CHANNEL_PACKET), 0);
		CHECK_EQ(buf_reserve(&b, CHANNEL_PACKET, &(uint8_t *){ 0 }), 0);
		CHECK_EQ(recv_buf(&s, &b), CHANNEL_DATA);
	}

	k.state = KEX_INIT;
	s.p.holding = true;
	CHECK_EQ(channel_room(a), 0);
	CHECK_EQ(channel_send(a, "x", 1), -EINVAL);
	CHECK_EQ(channel_consumed(a, CHANNEL_WINDOW), 0);
	CHECK_EQ(channel_eof(a), 0);
	CHECK_EQ(channel_eof(a), -EINVAL);
	CHECK_EQ(channel_close(a), 0);
	CHECK_EQ(channel_open_session(&s.t, &b2), 0);
	CHECK_EQ(server_open(&s, "x11", 40, 10, ""), CHANNEL_OPEN_REQUEST);
	x = s.last;
	CHECK_EQ(channel_accept(x), 0);
	CHECK_EQ(x->state, CHANNEL_OPEN);
	CHECK_EQ(channel_room(x), 0);

	/* No request before the server has our answer. */
	CHECK_EQ(channel_window_change(x, &(struct channel_winsize){ 0 }),
		 -EINVAL);
	CHECK(channels_due(&s.t));
	CHECK_EQ(s.t.n_due, 3);

	/* Nothing went, and nothing was held either. */
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(s.p.held.len, 0);
	CHECK_EQ(channels_flush(&s.t), 0);
	CHECK_EQ(sent(&s, &b), -1);

	/* The exchange is over: they go, each channel's in order. */
	k.state = KEX_IDLE;
	s.p.holding = false;
	CHECK_EQ(channels_flush(&s.t), 0);
	CHECK(!channels_due(&s.t));
	n = sent_types(&s, types, ids, ARRAY_SIZE(types));

	/* No adjust before our own CLOSE. */
	CHECK_EQ(n, 4);
	CHECK(types[0] == SSH_MSG_CHANNEL_EOF && ids[0] == PEER_ID);
	CHECK(types[1] == SSH_MSG_CHANNEL_CLOSE && ids[1] == PEER_ID);
	CHECK_EQ(types[2], SSH_MSG_CHANNEL_OPEN);
	CHECK(types[3] == SSH_MSG_CHANNEL_OPEN_CONFIRMATION && ids[3] == 40);
	CHECK_EQ(channel_room(x), 10);
	teardown(&s);

	/* An adjust alone waits, then goes. */
	opened(&s);
	s.t.k = &k;
	drain(&s);

	for (int i = 0; i < CHANNEL_WINDOW / CHANNEL_PACKET; i++) {
		msg(&b, SSH_MSG_CHANNEL_DATA);
		CHECK_EQ(buf_put_u32(&b, CHANNEL_PACKET), 0);
		CHECK_EQ(buf_reserve(&b, CHANNEL_PACKET, &(uint8_t *){ 0 }), 0);
		CHECK_EQ(recv_buf(&s, &b), CHANNEL_DATA);
	}

	k.state = KEX_INIT;
	CHECK_EQ(channel_consumed(s.ch, CHANNEL_WINDOW / 2), 0);
	CHECK_EQ(channel_consumed(s.ch, 1), 0);
	CHECK_EQ(sent(&s, &b), -1);
	k.state = KEX_IDLE;
	CHECK_EQ(channel_consumed(s.ch, 1), 0);
	CHECK(!channels_due(&s.t));
	n = sent_types(&s, types, ids, ARRAY_SIZE(types));
	CHECK(n == 1 && types[0] == SSH_MSG_CHANNEL_WINDOW_ADJUST);
	CHECK_EQ(s.ch->recv_window, CHANNEL_WINDOW / 2 + 2);
	CHECK_EQ(s.ch->consumed, 0);
	teardown(&s);

	/* The server's CLOSE meanwhile: ours waits, and so does the free. */
	opened(&s);
	s.t.k = &k;
	drain(&s);
	k.state = KEX_HYBRID;
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(channel_free(s.ch), 0);
	CHECK_EQ(s.t.n, 1);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_EOF), -EPROTO);
	teardown(&s);
	opened(&s);
	s.t.k = &k;
	drain(&s);
	k.state = KEX_HYBRID;
	CHECK_EQ(channel_eof(s.ch), 0);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_CLOSED);
	CHECK_EQ(channel_free(s.ch), 0);
	k.state = KEX_IDLE;
	CHECK_EQ(channels_flush(&s.t), 0);

	/* No EOF once the server has closed: only our CLOSE. */
	n = sent_types(&s, types, ids, ARRAY_SIZE(types));
	CHECK(n == 1 && types[0] == SSH_MSG_CHANNEL_CLOSE);
	CHECK_EQ(s.t.n, 0);
	teardown(&s);

	/* Freed open meanwhile, then closed by the server: ours still goes. */
	opened(&s);
	s.t.k = &k;
	drain(&s);
	k.state = KEX_INIT;
	CHECK_EQ(channel_free(s.ch), 0);
	CHECK_EQ(recv_simple(&s, SSH_MSG_CHANNEL_CLOSE), CHANNEL_WAIT);
	CHECK_EQ(s.t.n, 1);
	CHECK_EQ(sent(&s, &b), -1);
	CHECK_EQ(channel_open_session(&s.t, &c), 0);
	CHECK_EQ(c->id, 1);
	k.state = KEX_IDLE;
	CHECK_EQ(channels_flush(&s.t), 0);
	n = sent_types(&s, types, ids, ARRAY_SIZE(types));
	CHECK(n == 2 && types[0] == SSH_MSG_CHANNEL_CLOSE &&
	      ids[0] == PEER_ID && types[1] == SSH_MSG_CHANNEL_OPEN);
	CHECK_EQ(s.t.n, 1);
	teardown(&s);

	/*
	 * The server's open taken meanwhile, and ended or freed before the
	 * server has our answer: that goes first, then the rest.
	 */
	for (int freed = 0; freed < 2; freed++) {
		setup(&s);
		s.t.k = &k;
		k.state = KEX_INIT;
		CHECK_EQ(channels_allow(&s.t, "x11", true), 0);
		CHECK_EQ(server_open(&s, "x11", 40, 10, ""),
			 CHANNEL_OPEN_REQUEST);
		x = s.last;
		CHECK_EQ(channel_accept(x), 0);

		if (freed) {
			CHECK_EQ(channel_free(x), 0);
		} else {
			CHECK_EQ(channel_eof(x), 0);
			CHECK_EQ(channel_close(x), 0);
		}

		CHECK_EQ(sent(&s, &b), -1);
		k.state = KEX_IDLE;
		CHECK_EQ(channels_flush(&s.t), 0);
		n = sent_types(&s, types, ids, ARRAY_SIZE(types));
		CHECK_EQ(n, freed ? 2 : 3);
		CHECK_EQ(types[0], SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
		CHECK(freed || types[1] == SSH_MSG_CHANNEL_EOF);
		CHECK_EQ(types[n - 1], SSH_MSG_CHANNEL_CLOSE);

		for (size_t i = 0; i < n; i++)
			CHECK_EQ(ids[i], 40);

		teardown(&s);
	}

	/* Sent before the flush, a message goes after what waited. */
	opened(&s);
	s.t.k = &k;
	drain(&s);
	k.state = KEX_INIT;
	CHECK_EQ(channel_eof(s.ch), 0);
	k.state = KEX_IDLE;
	CHECK_EQ(channel_close(s.ch), 0);
	CHECK(!channels_due(&s.t));
	n = sent_types(&s, types, ids, ARRAY_SIZE(types));
	CHECK(n == 2 && types[0] == SSH_MSG_CHANNEL_EOF &&
	      types[1] == SSH_MSG_CHANNEL_CLOSE);
	teardown(&s);

	/* Every channel busy during one exchange: nothing is held. */
	setup(&s);
	s.t.k = &k;
	k.state = KEX_IDLE;

	for (size_t i = 0; i < CHANNELS_MAX; i++) {
		CHECK_EQ(channel_open_session(&s.t, &c), 0);
		CHECK_EQ(confirm_to(&s, i, i, 10, 10), CHANNEL_OPENED);
		msg_to(&b, SSH_MSG_CHANNEL_DATA, i);
		CHECK_EQ(buf_put_u32(&b, CHANNEL_PACKET), 0);
		CHECK_EQ(buf_reserve(&b, CHANNEL_PACKET, &(uint8_t *){ 0 }), 0);
		CHECK_EQ(recv_buf(&s, &b), CHANNEL_DATA);
		drain(&s);
	}

	k.state = KEX_INIT;
	s.p.holding = true;

	for (size_t i = 0; i < CHANNELS_MAX; i++) {
		c = s.t.slot[i];
		CHECK_EQ(channel_consumed(c, CHANNEL_PACKET), 0);
		CHECK_EQ(channel_eof(c), 0);
		CHECK_EQ(recv_simple_to(&s, SSH_MSG_CHANNEL_CLOSE, i),
			 CHANNEL_CLOSED);
		CHECK_EQ(channel_free(c), 0);
	}

	CHECK_EQ(s.p.held.len, 0);
	CHECK_EQ(s.t.n, CHANNELS_MAX);
	k.state = KEX_IDLE;
	s.p.holding = false;
	CHECK_EQ(channels_flush(&s.t), 0);
	CHECK_EQ(s.t.n, 0);
	n = sent_types(&s, types, ids, ARRAY_SIZE(types));
	CHECK_EQ(n, CHANNELS_MAX);

	for (size_t i = 0; i < n; i++)
		CHECK(types[i] == SSH_MSG_CHANNEL_CLOSE && ids[i] == i);

	teardown(&s);
}

int main(void)
{
	RUN(rekey);
	RUN(server_opens);
	RUN(open_unix);
	RUN(table);
	RUN(reuse);
	RUN(full);
	RUN(dropped);
	RUN(requests);
	RUN(sending);
	RUN(receiving);
	RUN(exit_and_close);
	RUN(opening);
	RUN(malformed);

	return test_result();
}
