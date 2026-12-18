// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A scripted SSH peer that misbehaves on request, for tests. It talks
 * over stdin and stdout, so tests reach it through the command
 * transport. The script comes from a file, or with -e from the
 * argument itself, one action per line:
 *
 *	line TEXT	send TEXT and CR LF
 *	version		send our identification line
 *	raw HEX		send these bytes
 *	packet HEX	send a plain packet with this payload
 *	flip N		flip bit N (0 is the top bit of the first byte)
 *			of what the next action sends
 *	chunk N MS	from now on write N bytes at a time, MS
 *			milliseconds apart; 0 for all at once
 *	sleep MS	wait
 *	close		close the stream and end
 *	expect-version	read the other side's identification line
 *	expect N	read a packet; its message number must be N
 *
 * Spaces in HEX are ignored. Empty lines and lines starting with # are
 * skipped. The packet layer here sends any message at any time and
 * takes any message, so that the tests can check the other side.
 *
 * Exit status: 0 at the end of the script, 1 if an expect failed or
 * the stream ended early, 2 for a bad script or an I/O error. Each
 * failure is reported on stderr. The peer ends after PEER_LIFETIME
 * seconds whatever happens, so that a test cannot hang on it.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "core/packet.h"
#include "core/version.h"
#include "util/buf.h"

#define PEER_LIFETIME	20
#define SCRIPT_MAX	(64 * 1024)

struct peer {
	struct version v;
	struct packet p;
	struct buf send;	/* what the current action sends */
	long flip;		/* bit to flip in it, or -1 */
	size_t chunk;
	long chunk_ms;
	unsigned int lineno;
};

/* Free everything, which ends the stream, and exit. */
static void __attribute__((noreturn)) peer_exit(struct peer *pr, int status)
{
	packet_free(&pr->p);
	buf_free(&pr->send);
	exit(status);
}

static void die(int status, struct peer *pr, const char *fmt, ...)
	__attribute__((format(printf, 3, 4), noreturn));

static void die(int status, struct peer *pr, const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "peer: script line %u: ", pr->lineno);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	peer_exit(pr, status);
}

static void sleep_ms(long ms)
{
	struct timespec ts = { ms / 1000, ms % 1000 * 1000000 };

	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

static void write_all(struct peer *pr, const uint8_t *data, size_t len)
{
	ssize_t n;

	while (len) {
		n = write(STDOUT_FILENO, data, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			die(2, pr, "write: %s", strerror(errno));
		data += n;
		len -= n;
	}
}

/* Send what the action put in pr->send, with the flip and chunking. */
static void flush(struct peer *pr)
{
	size_t off, n;

	if (pr->flip >= 0) {
		if ((size_t)pr->flip / 8 >= pr->send.len)
			die(2, pr, "flip %ld past the %zu bytes sent",
			    pr->flip, pr->send.len);
		pr->send.data[pr->flip / 8] ^= 0x80 >> pr->flip % 8;
		pr->flip = -1;
	}
	for (off = 0; off < pr->send.len; off += n) {
		n = pr->send.len - off;
		if (pr->chunk && n > pr->chunk)
			n = pr->chunk;
		if (off && pr->chunk_ms)
			sleep_ms(pr->chunk_ms);
		write_all(pr, pr->send.data + off, n);
	}
	buf_reset(&pr->send);
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;

	return -1;
}

/* Decode @s into @out. */
static void parse_hex(struct peer *pr, const char *s, struct buf *out)
{
	int hi = -1, d;

	for (; *s; s++) {
		if (*s == ' ' || *s == '\t')
			continue;
		d = hex_digit(*s);
		if (d < 0)
			die(2, pr, "bad hex digit '%c'", *s);
		if (hi < 0) {
			hi = d;
			continue;
		}
		if (buf_put_u8(out, hi << 4 | d))
			die(2, pr, "hex too long");
		hi = -1;
	}
	if (hi >= 0)
		die(2, pr, "odd number of hex digits");
}

static long parse_number(struct peer *pr, const char *s, char **end)
{
	long v;

	errno = 0;
	v = strtol(s, end, 10);
	if (errno || *end == s || v < 0)
		die(2, pr, "bad number '%s'", s);

	return v;
}

/* Read more of the stream into the version exchange or packet layer. */
static void peer_read(struct peer *pr)
{
	uint8_t data[4096];
	size_t len = sizeof(data), used = 0;
	ssize_t n;
	int err;

	if (pr->v.done && len > packet_room(&pr->p))
		len = packet_room(&pr->p);
	if (!len)
		die(2, pr, "receive buffer full");
	do
		n = read(STDIN_FILENO, data, len);
	while (n < 0 && errno == EINTR);
	if (n < 0)
		die(2, pr, "read: %s", strerror(errno));
	if (!n)
		die(1, pr, "the stream ended");
	if (!pr->v.done) {
		err = version_feed(&pr->v, data, n, &used);
		if (err && err != -EAGAIN)
			die(1, pr, "bad version line: %s", strerror(-err));
	}
	if (used < (size_t)n && packet_feed(&pr->p, data + used, n - used))
		die(2, pr, "receive buffer full");
}

static void expect_version(struct peer *pr)
{
	while (!pr->v.done)
		peer_read(pr);
}

static void expect_packet(struct peer *pr, long type)
{
	const uint8_t *payload;
	size_t len;
	int err;

	if (!pr->v.done)
		die(2, pr, "expect before expect-version");
	while ((err = packet_next(&pr->p, &payload, &len)) == -EAGAIN)
		peer_read(pr);
	if (err)
		die(1, pr, "bad packet: %s", strerror(-err));
	if (payload[0] != type)
		die(1, pr, "got message %u, not %ld", payload[0], type);
}

static void send_packet(struct peer *pr, const char *arg)
{
	const uint8_t *data;
	size_t len;
	struct buf payload;
	int err;

	buf_init(&payload, PACKET_PAYLOAD_MAX);
	parse_hex(pr, arg, &payload);
	err = packet_send(&pr->p, payload.data, payload.len);
	buf_free(&payload);
	if (err)
		die(2, pr, "packet_send: %s", strerror(-err));
	packet_out(&pr->p, &data, &len);
	if (buf_put_bytes(&pr->send, data, len) ||
	    packet_out_done(&pr->p, len))
		die(2, pr, "packet too long");
}

/* Run one script line, @s, which is changed. */
static void run_action(struct peer *pr, char *s)
{
	char *arg = strchr(s, ' '), *end;

	if (arg)
		*arg++ = 0;
	else
		arg = s + strlen(s);

	if (!strcmp(s, "line")) {
		if (buf_put_bytes(&pr->send, arg, strlen(arg)) ||
		    buf_put_bytes(&pr->send, "\r\n", 2))
			die(2, pr, "line too long");
		flush(pr);
	} else if (!strcmp(s, "version")) {
		if (version_put(&pr->v, &pr->send))
			die(2, pr, "version_put failed");
		flush(pr);
	} else if (!strcmp(s, "raw")) {
		parse_hex(pr, arg, &pr->send);
		flush(pr);
	} else if (!strcmp(s, "packet")) {
		send_packet(pr, arg);
		flush(pr);
	} else if (!strcmp(s, "flip")) {
		pr->flip = parse_number(pr, arg, &end);
	} else if (!strcmp(s, "chunk")) {
		pr->chunk = parse_number(pr, arg, &end);
		pr->chunk_ms = parse_number(pr, end, &end);
	} else if (!strcmp(s, "sleep")) {
		sleep_ms(parse_number(pr, arg, &end));
	} else if (!strcmp(s, "close")) {
		peer_exit(pr, 0);
	} else if (!strcmp(s, "expect-version")) {
		expect_version(pr);
	} else if (!strcmp(s, "expect")) {
		expect_packet(pr, parse_number(pr, arg, &end));
	} else {
		die(2, pr, "unknown action '%s'", s);
	}
}

static char *read_file(const char *path)
{
	static char script[SCRIPT_MAX + 1];
	size_t n;
	FILE *f;

	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "peer: %s: %s\n", path, strerror(errno));
		exit(2);
	}
	n = fread(script, 1, SCRIPT_MAX + 1, f);
	if (ferror(f) || n > SCRIPT_MAX) {
		fprintf(stderr, "peer: %s: unreadable or too long\n", path);
		exit(2);
	}
	fclose(f);
	script[n] = 0;

	return script;
}

int main(int argc, char **argv)
{
	struct peer pr = { .flip = -1 };
	char *script, *s, *nl;

	if (argc == 3 && !strcmp(argv[1], "-e")) {
		script = argv[2];
	} else if (argc == 2) {
		script = read_file(argv[1]);
	} else {
		fputs("usage: macssh-peer SCRIPT-FILE\n"
		      "       macssh-peer -e SCRIPT\n", stderr);
		return 2;
	}
	alarm(PEER_LIFETIME);

	version_init(&pr.v);
	packet_init(&pr.p);
	/* Send and take anything, whatever strict KEX says. */
	pr.p.recv_kex_done = true;
	pr.p.send_kex_done = true;
	buf_init(&pr.send, 2 * PACKET_LEN_MAX);

	for (s = script; *s; s = nl) {
		nl = strchr(s, '\n');
		if (nl)
			*nl++ = 0;
		else
			nl = s + strlen(s);
		pr.lineno++;
		if (*s && *s != '#')
			run_action(&pr, s);
	}
	peer_exit(&pr, 0);
}
