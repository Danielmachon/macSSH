// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A scripted SSH peer that misbehaves on request, for tests. It talks
 * over stdin and stdout, so tests reach it through the command
 * transport. The script comes from a file, or with -e from the
 * argument itself, one action per line:
 *
 *	line TEXT	send TEXT and CR LF
 *	version [HEX]	send our identification line, or the one with
 *			these bytes, which the key exchange then uses
 *	raw HEX		send these bytes
 *	packet HEX	send a plain packet with this payload
 *	flip N		flip bit N (0 is the top bit of the first byte)
 *			of what the next action sends
 *	chunk N MS	from now on write N bytes at a time, MS
 *			milliseconds apart; 0 for all at once
 *	sleep MS	wait, or end if the other side closes meanwhile
 *	close		close the stream and end
 *	expect-version	read the other side's identification line
 *	quiet MS	nothing may have come after that line, and nothing
 *			may come for MS milliseconds
 *	expect N [HEX]	read a packet; its message number must be N,
 *			and what follows it must start with HEX
 *	hostkey HEX	use the host key with these 64 bytes of seeds
 *			(ML-DSA then Ed25519), not a fresh one
 *	kex [FAULT]	run a key exchange as the server, with a fresh
 *			host key: the first, or a rekey. With a FAULT,
 *			our KEXINIT or reply is changed as it goes out:
 *			sig-flip, sig-name, sig-short, key-name,
 *			key-short, reply-short, trailing or no-strict
 *
 *	pass [HOW]	make a connection, pass one end of it over stdout,
 *			and end; a child goes on with the script at the
 *			other end. HOW: tcp for a TCP one and not a Unix
 *			one, twice for two descriptors of it in the one
 *			message, stay for not ending
 *	exec COMMAND	become this shell command
 *
 * Spaces in HEX are ignored. Empty lines and lines starting with # are
 * skipped. The packet layer here sends any message at any time and
 * takes any message, so that the tests can check the other side. Once
 * a key exchange is done, packets use its keys.
 *
 * Exit status: 0 at the end of the script, 1 if an expect failed or
 * the stream ended early, 2 for a bad script or an I/O error. Each
 * failure is reported on stderr. The peer ends after PEER_LIFETIME
 * seconds whatever happens, so that a test cannot hang on it; not so
 * what exec makes of it.
 */

#define _GNU_SOURCE	/* POLLRDHUP */

#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "core/kex.h"
#include "core/packet.h"
#include "core/ssh.h"
#include "core/version.h"
#include "crypto/crypto.h"
#include "util/buf.h"
#include "util/mem.h"

#define PEER_LIFETIME	20
#define SCRIPT_MAX	(64 * 1024)

struct peer {
	struct version v;
	struct packet p;
	struct buf send;	/* what the current action sends */
	size_t fed;		/* bytes after the other side's line */
	long flip;		/* bit to flip in it, or -1 */
	size_t chunk;
	long chunk_ms;
	unsigned int lineno;
	struct kex k;
	struct crypto_sig_key *key;	/* NULL until the first kex */
};

/* Free everything, which ends the stream, and exit. */
static void __attribute__((noreturn)) peer_exit(struct peer *pr, int status)
{
	if (pr->key) {
		kex_free(&pr->k);
		crypto_sig_key_free(pr->key);
	}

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

/* No use to wait on for one that is gone, who may wait for our end. */
static void sleep_open(struct peer *pr, long ms)
{
	struct pollfd in = { .fd = STDIN_FILENO, .events = POLLRDHUP };

	if (poll(&in, 1, ms) > 0)
		peer_exit(pr, 0);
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
	size_t len, used = 0;
	uint8_t data[4096];
	ssize_t n;
	int err;

	len = sizeof(data);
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

	pr->fed += n - used;
}

static void expect_version(struct peer *pr)
{
	while (!pr->v.done)
		peer_read(pr);
}

static void expect_quiet(struct peer *pr, long ms)
{
	struct pollfd in = { .fd = STDIN_FILENO, .events = POLLIN };
	int n;

	if (!pr->v.done)
		die(2, pr, "quiet before expect-version");

	if (ms > INT_MAX)
		die(2, pr, "quiet %ld is too long", ms);

	if (pr->fed)
		die(1, pr, "%zu bytes came after the identification line",
		    pr->fed);

	do
		n = poll(&in, 1, ms);
	while (n < 0 && errno == EINTR);

	if (n < 0)
		die(2, pr, "poll: %s", strerror(errno));

	if (n)
		die(1, pr, "something came within %ld ms", ms);
}

static void expect_packet(struct peer *pr, long type, const char *rest)
{
	const uint8_t *payload;
	struct buf want;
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

	buf_init(&want, PACKET_PAYLOAD_MAX);
	parse_hex(pr, rest, &want);
	if (want.len &&
	    (want.len > len - 1 || memcmp(payload + 1, want.data, want.len)))
		die(1, pr, "message %ld does not go on as expected", type);

	buf_free(&want);
}

static void send_packet(struct peer *pr, const char *arg)
{
	const uint8_t *data;
	struct buf payload;
	size_t len;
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

enum fault {
	F_NONE,
	F_SIG_FLIP,
	F_SIG_NAME,
	F_SIG_SHORT,
	F_KEY_NAME,
	F_KEY_SHORT,
	F_REPLY_SHORT,
	F_TRAILING,
	F_NO_STRICT,
};

static const char *const fault_names[] = {
	[F_NONE] = "",
	[F_SIG_FLIP] = "sig-flip",
	[F_SIG_NAME] = "sig-name",
	[F_SIG_SHORT] = "sig-short",
	[F_KEY_NAME] = "key-name",
	[F_KEY_SHORT] = "key-short",
	[F_REPLY_SHORT] = "reply-short",
	[F_TRAILING] = "trailing",
	[F_NO_STRICT] = "no-strict",
};

/* Read a string from @r, or die: the payload is our own. */
static void get_string(struct peer *pr, struct rd *r, const uint8_t **p,
		       size_t *len)
{
	if (rd_string(r, p, len))
		die(2, pr, "cannot parse our own message");
}

/* A blob of string @name and the @len bytes at @data. */
static void put_blob(struct peer *pr, struct buf *out, const char *name,
		     const uint8_t *data, size_t len)
{
	if (buf_put_u32(out, 4 + strlen(name) + 4 + len) ||
	    buf_put_cstring(out, name) || buf_put_string(out, data, len))
		die(2, pr, "reply too long");
}

/* Our reply, @in, with fault @f in @out. */
static void fault_reply(struct peer *pr, enum fault f, const uint8_t *in,
			size_t len, struct buf *out)
{
	size_t k_s_len, s_reply_len, sig_blob_len, name_len, pub_len, sig_len;
	const char *key_name = KEX_HOST_KEY_ALG, *sig_name = KEX_HOST_KEY_ALG;
	const uint8_t *k_s, *s_reply, *sig_blob, *name, *pub, *sig;
	struct rd r, b;

	rd_init(&r, in + 1, len - 1);
	get_string(pr, &r, &k_s, &k_s_len);
	get_string(pr, &r, &s_reply, &s_reply_len);
	get_string(pr, &r, &sig_blob, &sig_blob_len);
	rd_init(&b, k_s, k_s_len);
	get_string(pr, &b, &name, &name_len);
	get_string(pr, &b, &pub, &pub_len);
	rd_init(&b, sig_blob, sig_blob_len);
	get_string(pr, &b, &name, &name_len);
	get_string(pr, &b, &sig, &sig_len);

	switch (f) {
	case F_SIG_NAME:
		sig_name = "ssh-mldsa65-ed25519";
		break;
	case F_SIG_SHORT:
		sig_len--;
		break;
	case F_KEY_NAME:
		key_name = "ssh-ed25519";
		break;
	case F_KEY_SHORT:
		pub_len--;
		break;
	case F_REPLY_SHORT:
		s_reply_len--;
		break;
	default:
		break;
	}

	if (buf_put_u8(out, SSH_MSG_KEX_HYBRID_REPLY))
		die(2, pr, "reply too long");

	put_blob(pr, out, key_name, pub, pub_len);

	if (buf_put_string(out, s_reply, s_reply_len))
		die(2, pr, "reply too long");

	put_blob(pr, out, sig_name, sig, sig_len);

	if (f == F_SIG_FLIP)
		out->data[out->len - 100] ^= 0x10;

	if (f == F_TRAILING && buf_put_u8(out, 0))
		die(2, pr, "reply too long");
}

/* Our KEXINIT, @in, without the strict KEX marker, in @out. */
static void fault_kexinit(struct peer *pr, const uint8_t *in, size_t len,
			  struct buf *out)
{
	struct kex_init ki;

	if (kex_parse_kexinit(in, len, &ki))
		die(2, pr, "cannot parse our own KEXINIT");

	if (buf_put_bytes(out, in, 1 + 16) ||
	    buf_put_cstring(out, KEX_METHOD ",ext-info-s"))
		die(2, pr, "KEXINIT too long");

	for (int i = 1; i < KEX_LISTS; i++) {
		if (buf_put_string(out, ki.list[i], ki.list_len[i]))
			die(2, pr, "KEXINIT too long");
	}

	if (buf_put_bool(out, false) || buf_put_u32(out, 0))
		die(2, pr, "KEXINIT too long");
}

/*
 * Move what the key exchange queued to the send buffer. Until our
 * NEWKEYS, packets are plain, so one with a @fault is made again.
 */
static void kex_out(struct peer *pr, enum fault fault)
{
	size_t len, off = 0, plen;
	const uint8_t *data;
	struct packet plain;
	struct buf payload;
	uint8_t type = 0;

	packet_out(&pr->p, &data, &len);
	packet_init(&plain);
	plain.send_kex_done = true;
	buf_init(&payload, PACKET_LEN_MAX);

	while (fault && type != SSH_MSG_NEWKEYS && len - off >= 6) {
		const uint8_t *pkt = data + off;
		const uint8_t *pl = pkt + 5;
		size_t pl_len;

		plen = (size_t)pkt[0] << 24 | pkt[1] << 16 | pkt[2] << 8 |
		       pkt[3];
		pl_len = plen - 1 - pkt[4];
		type = pl[0];
		buf_reset(&payload);

		if (type == SSH_MSG_KEX_HYBRID_REPLY && fault != F_NO_STRICT)
			fault_reply(pr, fault, pl, pl_len, &payload);
		else if (type == SSH_MSG_KEXINIT && fault == F_NO_STRICT)
			fault_kexinit(pr, pl, pl_len, &payload);
		else if (buf_put_bytes(&payload, pl, pl_len))
			die(2, pr, "packet too long");

		if (packet_send(&plain, payload.data, payload.len))
			die(2, pr, "packet too long");

		off += 4 + plen;
	}

	packet_out(&plain, &data, &plen);
	if (plen && buf_put_bytes(&pr->send, data, plen))
		die(2, pr, "packet too long");

	packet_out(&pr->p, &data, &len);
	if (len > off && buf_put_bytes(&pr->send, data + off, len - off))
		die(2, pr, "packet too long");

	if (packet_out_done(&pr->p, len))
		die(2, pr, "packet_out_done failed");

	buf_free(&payload);
	packet_free(&plain);
	flush(pr);
}

static void run_kex(struct peer *pr, const char *arg)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	enum fault fault = F_NONE;
	const uint8_t *payload;
	unsigned int target;
	size_t len;
	int err;

	while (strcmp(arg, fault_names[fault]))
		if (++fault == ARRAY_SIZE(fault_names))
			die(2, pr, "unknown fault '%s'", arg);

	if (!pr->v.done)
		die(2, pr, "kex before expect-version");

	/* Packets are sealed in a rekey, so they cannot be made again. */
	if (fault && pr->key && pr->k.done)
		die(2, pr, "a fault only in the first kex");

	if (!pr->key) {
		if (crypto_sig_key_generate(&pr->key, priv, sizeof(priv)) ||
		    kex_setup_server(&pr->k, &pr->p, &pr->v, pr->key))
			die(2, pr, "no host key");

		mem_wipe(priv, sizeof(priv));
	}

	target = pr->k.done + 1;
	err = pr->k.done ? kex_rekey(&pr->k) : kex_start(&pr->k);

	/* The client may have started it. */
	if (err && err != -EBUSY)
		die(2, pr, "kex: %s", strerror(-err));

	kex_out(pr, fault);

	while (pr->k.done < target) {
		while ((err = packet_next(&pr->p, &payload, &len)) == -EAGAIN)
			peer_read(pr);

		if (err)
			die(1, pr, "bad packet: %s", strerror(-err));

		err = kex_recv(&pr->k, payload, len);
		if (err == KEX_PASS)
			die(1, pr, "message %u during the key exchange",
			    payload[0]);

		if (err)
			die(1, pr, "kex: %s, %s", strerror(-err),
			    kex_refusal_str(pr->k.why));

		kex_out(pr, fault);
	}
}

/* Use the host key with the seeds in @arg, before the first kex. */
static void set_host_key(struct peer *pr, const char *arg)
{
	struct buf priv;

	if (pr->key)
		die(2, pr, "hostkey given twice, or after the first kex");

	buf_init(&priv, CRYPTO_SIG_PRIV_LEN);
	parse_hex(pr, arg, &priv);
	if (priv.len != CRYPTO_SIG_PRIV_LEN ||
	    crypto_sig_key_new(&pr->key, priv.data, priv.len) ||
	    kex_setup_server(&pr->k, &pr->p, &pr->v, pr->key))
		die(2, pr, "bad host key");

	buf_free(&priv);
}

/* An identification line of our own, @arg in hex, if not empty. */
static void set_version(struct peer *pr, const char *arg)
{
	struct buf line;

	if (!*arg)
		return;

	buf_init(&line, VERSION_LINE_MAX);
	parse_hex(pr, arg, &line);
	memcpy(pr->v.local, line.data, line.len);
	pr->v.local[line.len] = '\0';
	buf_free(&line);
}

/* As socketpair(), but a TCP connection over the loopback. */
static int tcp_pair(int sv[2])
{
	struct sockaddr_in a = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct sockaddr *sa;
	socklen_t len;
	int l;

	sa = (struct sockaddr *)&a;
	l = socket(AF_INET, SOCK_STREAM, 0);
	len = sizeof(a);

	sv[0] = socket(AF_INET, SOCK_STREAM, 0);

	if (l < 0 || sv[0] < 0 || bind(l, sa, len) || listen(l, 1) ||
	    getsockname(l, sa, &len) || connect(sv[0], sa, len))
		return -1;

	sv[1] = accept(l, NULL, NULL);
	close(l);

	return sv[1] < 0 ? -1 : 0;
}

/* Send the descriptor @fd over stdout, with one byte; @twice if so. */
static int send_fd(int fd, bool twice)
{
	struct iovec iov = { .iov_base = "", .iov_len = 1 };
	const int fds[] = { fd, fd };
	size_t len = twice ? sizeof(fds) : sizeof(fd);
	union {
		struct cmsghdr first;
		char room[CMSG_SPACE(sizeof(fds))];
	} control = { 0 };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = &control,
		.msg_controllen = CMSG_SPACE(len),
	};
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);

	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(len);
	memcpy(CMSG_DATA(cmsg), fds, len);

	return sendmsg(STDOUT_FILENO, &msg, 0) == 1 ? 0 : -1;
}

static void pass_connection(struct peer *pr, const char *arg)
{
	int sv[2], err;
	pid_t pid;

	err = strcmp(arg, "tcp") ? socketpair(AF_UNIX, SOCK_STREAM, 0, sv) :
				   tcp_pair(sv);
	if (err)
		die(2, pr, "no connection to pass: %s", strerror(errno));

	pid = fork();
	if (pid < 0)
		die(2, pr, "fork: %s", strerror(errno));

	if (pid) {
		if (send_fd(sv[0], !strcmp(arg, "twice")))
			die(2, pr, "sendmsg: %s", strerror(errno));

		/* Until we are ended, or the alarm. */
		while (!strcmp(arg, "stay"))
			pause();

		peer_exit(pr, 0);
	}

	/* A child does not inherit the alarm. */
	alarm(PEER_LIFETIME);

	if (dup2(sv[1], STDIN_FILENO) < 0 || dup2(sv[1], STDOUT_FILENO) < 0)
		die(2, pr, "dup2: %s", strerror(errno));

	close(sv[0]);
	close(sv[1]);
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
		set_version(pr, arg);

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
		sleep_open(pr, parse_number(pr, arg, &end));
	} else if (!strcmp(s, "close")) {
		peer_exit(pr, 0);
	} else if (!strcmp(s, "expect-version")) {
		expect_version(pr);
	} else if (!strcmp(s, "quiet")) {
		expect_quiet(pr, parse_number(pr, arg, &end));
	} else if (!strcmp(s, "expect")) {
		long type = parse_number(pr, arg, &end);

		expect_packet(pr, type, end);
	} else if (!strcmp(s, "hostkey")) {
		set_host_key(pr, arg);
	} else if (!strcmp(s, "kex")) {
		run_kex(pr, arg);
	} else if (!strcmp(s, "pass")) {
		pass_connection(pr, arg);
	} else if (!strcmp(s, "exec")) {
		alarm(0);
		execl("/bin/sh", "sh", "-c", arg, NULL);
		die(2, pr, "exec: %s", strerror(errno));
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

	if (crypto_init()) {
		fputs("peer: crypto_init failed\n", stderr);
		return 2;
	}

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
