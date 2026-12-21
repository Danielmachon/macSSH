// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdlib.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/trace.h"
#include "core/ssh.h"
#include "util/buf.h"
#include "util/log.h"
#include "util/mem.h"

#define SECRET	"hunter2"

static char dir[TEST_DIR_MAX], path[TEST_DIR_MAX + 8];
static char text[65536];

/* What trace_packet() logs for the message in @b, at debug3. */
static const char *trace(bool sent, const struct buf *b)
{
	FILE *f;

	unlink(path);
	CHECK_EQ(log_to_file(path), 0);
	log_set_level(LOG_DEBUG3);
	trace_packet(NULL, sent, 7, b->data, b->len);
	log_set_level(LOG_INFO);
	CHECK_EQ(log_to_file(NULL), 0);
	text[0] = '\0';
	f = fopen(path, "r");
	CHECK(f);

	if (f) {
		text[fread(text, 1, sizeof(text) - 1, f)] = '\0';
		fclose(f);
	}

	return text;
}

static void has(const char *s, const char *what)
{
	if (!strstr(s, what))
		fprintf(stderr, "wanted \"%s\" in: %s\n", what, s);

	CHECK(strstr(s, what));
}

static void lacks(const char *s, const char *what)
{
	if (strstr(s, what))
		fprintf(stderr, "did not want \"%s\" in: %s\n", what, s);

	CHECK(!strstr(s, what));
}

/* A user auth request for @method, with the secret after it. */
static void userauth(struct buf *b, const char *method)
{
	buf_reset(b);
	CHECK_EQ(buf_put_u8(b, SSH_MSG_USERAUTH_REQUEST), 0);
	CHECK_EQ(buf_put_cstring(b, "user"), 0);
	CHECK_EQ(buf_put_cstring(b, "ssh-connection"), 0);
	CHECK_EQ(buf_put_cstring(b, method), 0);
	CHECK_EQ(buf_put_bool(b, false), 0);
	CHECK_EQ(buf_put_cstring(b, SECRET), 0);
}

TEST(names_and_dump)
{
	static const uint8_t newkeys[] = { SSH_MSG_NEWKEYS };
	const char *t;
	struct buf b;

	buf_init(&b, BUF_U32_LEN + PACKET_PAYLOAD_MAX);
	CHECK_EQ(buf_put_bytes(&b, newkeys, sizeof(newkeys)), 0);
	t = trace(true, &b);
	has(t, "debug3: packet sent #7: 21 NEWKEYS, 1 bytes\n");
	has(t, "debug3:   0000: 15\n");

	/* A number with no name, and a long one cut. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, 200), 0);

	for (int i = 0; i < TRACE_DUMP_MAX; i++)
		CHECK_EQ(buf_put_u8(&b, i), 0);

	t = trace(false, &b);
	has(t, "packet taken #7: 200 , 1025 bytes\n");
	has(t, "  0010: 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e\n");
	has(t, "  1 bytes more\n");
	buf_free(&b);
}

TEST(blanked)
{
	bool secret = true;
	const char *t;
	struct buf b;

	buf_init(&b, BUF_U32_LEN + PACKET_PAYLOAD_MAX);

	/* A password, but not a public key's request. */
	/* Shown up to the method; its bool and string blanked. */
	userauth(&b, "password");
	t = trace(true, &b);
	has(t, "packet sent #7: 50 USERAUTH_REQUEST\n");
	has(t, "  0020: 61 73 73 77 6f 72 64\n");
	has(t, "  the rest blanked\n");
	lacks(t, " bytes");
	userauth(&b, "publickey");
	t = trace(true, &b);
	has(t, "  0030: 74 65 72 32\n");
	lacks(t, "blanked");

	/* Channel data, either way; its channel and length are shown. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_DATA), 0);
	CHECK_EQ(buf_put_u32(&b, 3), 0);
	CHECK_EQ(buf_put_cstring(&b, SECRET), 0);
	t = trace(false, &b);
	has(t, "0000: 5e 00 00 00 03 00 00 00 07\n");
	has(t, "  7 bytes blanked\n");
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_EXTENDED_DATA), 0);
	CHECK_EQ(buf_put_u32(&b, 3), 0);
	CHECK_EQ(buf_put_u32(&b, 1), 0);
	CHECK_EQ(buf_put_cstring(&b, SECRET), 0);
	t = trace(true, &b);
	has(t, "  0000: 5f 00 00 00 03 00 00 00 01 00 00 00 07\n");
	has(t, "  7 bytes blanked\n");

	/* A variable's value, but not its name. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_REQUEST), 0);
	CHECK_EQ(buf_put_u32(&b, 0), 0);
	CHECK_EQ(buf_put_cstring(&b, "env"), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(buf_put_cstring(&b, "TOKEN"), 0);
	CHECK_EQ(buf_put_cstring(&b, SECRET), 0);
	t = trace(true, &b);
	has(t, "  0010: 05 54 4f 4b 45 4e\n");
	has(t, "  11 bytes blanked\n");

	/* An X11 cookie, but not its protocol. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_REQUEST), 0);
	CHECK_EQ(buf_put_u32(&b, 0), 0);
	CHECK_EQ(buf_put_cstring(&b, "x11-req"), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(buf_put_bool(&b, false), 0);
	CHECK_EQ(buf_put_cstring(&b, "MIT"), 0);
	CHECK_EQ(buf_put_cstring(&b, SECRET), 0);
	CHECK_EQ(buf_put_u32(&b, 0), 0);
	t = trace(true, &b);
	has(t, "  0010: 01 00 00 00 00 03 4d 49 54\n");
	has(t, "  15 bytes blanked\n");

	/* Other requests have nothing to hide. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_REQUEST), 0);
	CHECK_EQ(buf_put_u32(&b, 0), 0);
	CHECK_EQ(buf_put_cstring(&b, "pty-req"), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(buf_put_cstring(&b, "xterm"), 0);
	CHECK_EQ(buf_put_u32(&b, 80), 0);
	lacks(trace(true, &b), "blanked");
	CHECK_EQ(trace_shown(true, b.data, b.len, &secret), b.len);
	CHECK(!secret);

	/* Keyboard-interactive answers we send. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_USERAUTH_INFO_RESPONSE), 0);
	CHECK_EQ(buf_put_u32(&b, 1), 0);
	CHECK_EQ(buf_put_cstring(&b, SECRET), 0);
	t = trace(true, &b);
	has(t, "packet sent #7: 61 USERAUTH_INFO_RESPONSE\n");
	has(t, "  0000: 3d\n");
	has(t, "  the rest blanked\n");
	lacks(t, " bytes");

	/* And those of a server, which has none to send, are shown. */
	lacks(trace(false, &b), "blanked");

	/* Cut short: shown, as nothing secret fits. */
	buf_reset(&b);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_CHANNEL_DATA), 0);
	CHECK_EQ(buf_put_u8(&b, 0), 0);
	has(trace(true, &b), "0000: 5e 00\n");
	buf_free(&b);
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_trace");
	snprintf(path, sizeof(path), "%s/log", dir);
	RUN(names_and_dump);
	RUN(blanked);

	return test_result();
}
