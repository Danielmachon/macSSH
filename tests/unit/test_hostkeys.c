// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The host key update against crafted lists and proofs: what is asked,
 * and what known_hosts holds after. interop_macssh shows it with sshd.
 */

#include <errno.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/config.h"
#include "client/conn.h"
#include "client/hostkey.h"
#include "client/hostkeys.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

#define HOST		"example.com"
#define KEYS		3
#define DIR_SIZE	TEST_DIR_MAX
#define PATH_SIZE	(DIR_SIZE + 32)
#define TEXT_MAX	16384
#define MSG_MAX		(64 * 1024)
#define OPT_SIZE	(2 * PATH_SIZE + 32)

static char dir[DIR_SIZE], known[PATH_SIZE], known2[PATH_SIZE];
static char global[PATH_SIZE];
static struct crypto_sig_key *priv[KEYS];
static uint8_t pub[KEYS][CRYPTO_SIG_PUB_LEN];
static char line[KEYS][KH_ENTRY_MAX + 1];

struct side {
	struct config cfg;
	struct conn c;
	struct hostkeys h;
	struct packet peer;
};

/* A connection logged in to HOST, whose key known_hosts gave. */
static void setup(struct side *s, const char *opt)
{
	char o[OPT_SIZE];

	memset(s, 0, sizeof(*s));
	config_init(&s->cfg);
	snprintf(o, sizeof(o), "UserKnownHostsFile %s %s", known, known2);
	CHECK_EQ(config_option(&s->cfg, o), 0);
	snprintf(o, sizeof(o), "GlobalKnownHostsFile %s", global);
	CHECK_EQ(config_option(&s->cfg, o), 0);

	/* A file of our own makes it no by default, as with OpenSSH. */
	if (opt)
		CHECK_EQ(config_option(&s->cfg, opt), 0);

	CHECK_EQ(config_option(&s->cfg, "UpdateHostKeys yes"), 0);
	CHECK_EQ(config_target(&s->cfg, HOST, NULL, dir, "u"), 0);
	CHECK_EQ(config_finish(&s->cfg), 0);
	s->c.cfg = &s->cfg;
	strcpy(s->c.name, HOST);
	s->c.key = CONN_KEY_KNOWN;
	s->c.kh.at.file = s->cfg.user_known_hosts.path[0];
	memcpy(s->c.host_pub, pub[0], CRYPTO_SIG_PUB_LEN);
	memset(s->c.k.session_id, 0x5e, sizeof(s->c.k.session_id));
	packet_init(&s->c.p);
	s->c.p.send_kex_done = true;
	s->c.p.recv_kex_done = true;
	packet_init(&s->peer);
	s->peer.send_kex_done = true;
	s->peer.recv_kex_done = true;
}

static void teardown(struct side *s)
{
	packet_free(&s->c.p);
	packet_free(&s->peer);
	config_free(&s->cfg);
}

/* What the connection sent, as the peer reads it; NULL for none. */
static const uint8_t *sent(struct side *s, size_t *len)
{
	const uint8_t *data, *pl;
	size_t n;

	packet_out(&s->c.p, &data, &n);
	CHECK_EQ(packet_feed(&s->peer, data, n), 0);
	CHECK_EQ(packet_out_done(&s->c.p, n), 0);

	return packet_next(&s->peer, &pl, len) ? NULL : pl;
}

/* Keep what goes to stderr, warnings too, until heard() gives it. */
static FILE *heard_file;
static int heard_fd;

static void listen_in(void)
{
	heard_file = tmpfile();
	heard_fd = dup(STDERR_FILENO);
	CHECK(heard_file && heard_fd >= 0);
	fflush(stderr);
	dup2(fileno(heard_file), STDERR_FILENO);
	log_set_level(LOG_WARN);
}

static const char *heard(void)
{
	static char text[TEXT_MAX];
	size_t n;

	log_set_level(LOG_ERR);
	fflush(stderr);
	dup2(heard_fd, STDERR_FILENO);
	close(heard_fd);
	rewind(heard_file);
	n = fread(text, 1, sizeof(text) - 1, heard_file);
	text[n] = '\0';
	fclose(heard_file);

	return text;
}

static void put_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	CHECK(f && fputs(text, f) >= 0);

	if (f)
		fclose(f);
}

static void put_known(const char *text)
{
	put_file(known, text);
	unlink(known2);
}

static const char *slurp_file(const char *path)
{
	static char text[TEXT_MAX];
	FILE *f = fopen(path, "r");
	size_t n = 0;

	if (f) {
		n = fread(text, 1, sizeof(text) - 1, f);
		fclose(f);
	}

	text[n] = '\0';

	return text;
}

static const char *slurp(void)
{
	return slurp_file(known);
}

/* hostkeys-00 with the keys of @idx (-1 ends), and @raw blobs after. */
static int offer(struct side *s, const int *idx, const struct buf *raw)
{
	const uint8_t *name;
	struct buf b;
	uint8_t type;
	struct rd r;
	bool want;
	size_t n;
	int err;

	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_GLOBAL_REQUEST), 0);
	CHECK_EQ(buf_put_cstring(&b, HOSTKEYS_ADVERT), 0);
	CHECK_EQ(buf_put_bool(&b, false), 0);

	for (; *idx >= 0; idx++)
		CHECK_EQ(kex_put_blob(&b, pub[*idx], CRYPTO_SIG_PUB_LEN), 0);

	if (raw)
		CHECK_EQ(buf_put_bytes(&b, raw->data, raw->len), 0);

	rd_init(&r, b.data, b.len);
	CHECK(!rd_u8(&r, &type) && !rd_string(&r, &name, &n) &&
	      !rd_bool(&r, &want));
	err = hostkeys_offered(&s->h, &s->c, &r);
	buf_free(&b);

	return err;
}

#define OFFER(s, ...)	offer(s, (const int[]){ __VA_ARGS__, -1 }, NULL)

/* The prove request sent: the indexes of the keys it names, in @idx. */
static size_t asked(struct side *s, int *idx)
{
	const uint8_t *pl, *name, *blob, *key;
	size_t len, n, blob_len, count = 0;
	struct rd r;
	bool want;

	pl = sent(s, &len);
	if (!pl)
		return 0;

	rd_init(&r, pl + 1, len - 1);
	CHECK_EQ(pl[0], SSH_MSG_GLOBAL_REQUEST);
	CHECK(!rd_string(&r, &name, &n) && n == strlen(HOSTKEYS_PROVE) &&
	      !memcmp(name, HOSTKEYS_PROVE, n));
	CHECK(!rd_bool(&r, &want) && want);
	while (rd_left(&r)) {
		CHECK_EQ(rd_string(&r, &blob, &blob_len), 0);
		CHECK_EQ(kex_parse_blob(blob, blob_len, CRYPTO_SIG_PUB_LEN,
					&key), 0);

		for (int i = 0; i < KEYS; i++) {
			if (!memcmp(key, pub[i], CRYPTO_SIG_PUB_LEN))
				idx[count] = i;
		}

		count++;
	}

	return count;
}

/* A proof of key @i, signed by key @by, with the session ID @id. */
static void put_proof(struct buf *b, int i, int by, uint8_t id)
{
	uint8_t sid[KEX_HASH_LEN], sig[CRYPTO_SIG_LEN];
	struct buf data;

	memset(sid, id, sizeof(sid));
	buf_init(&data, MSG_MAX);
	CHECK_EQ(hostkeys_signed_data(&data, sid, sizeof(sid), pub[i]), 0);
	CHECK_EQ(crypto_sig_sign(priv[by], data.data, data.len, sig,
				 sizeof(sig)), 0);
	CHECK_EQ(kex_put_blob(b, sig, sizeof(sig)), 0);
	buf_free(&data);
}

/* The server's reply proving the keys of @idx (-1 ends). */
static int prove(struct side *s, const int *idx, int bad, bool trailing)
{
	struct buf b;
	int err;

	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_REQUEST_SUCCESS), 0);

	for (int n = 0; *idx >= 0; idx++, n++)
		put_proof(&b, *idx, n == bad ? (*idx + 1) % KEYS : *idx,
			  0x5e);

	if (trailing)
		CHECK_EQ(buf_put_u8(&b, 0), 0);

	err = hostkeys_proved(&s->h, &s->c, b.data, b.len);
	buf_free(&b);

	return err;
}

/* The key is known for another name of the host as well, such as h. */
TEST(two_names)
{
	static const int one[] = { 1, -1 };
	char want[3 * TEXT_MAX];
	int idx[KEYS];
	struct side s;

	snprintf(want, sizeof(want), "%s\nh%s\n", line[0],
		 line[0] + strlen(HOST));
	put_known(want);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 1);
	CHECK_EQ(prove(&s, one, -1, false), 0);
	strcat(want, line[1]);
	strcat(want, "\n");
	CHECK(!strcmp(slurp(), want));
	teardown(&s);

	/* A key that is revoked for the other name is not learned. */
	snprintf(want, sizeof(want), "%s\n@revoked h%s\n", line[0],
		 line[1] + strlen(HOST));
	put_known(want);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 0);
	CHECK(!strcmp(slurp(), want));
	teardown(&s);

	/* One that is to go stays, as the other name may still need it. */
	snprintf(want, sizeof(want), "%s\n%s\nh%s\n", line[0], line[1],
		 line[0] + strlen(HOST));
	put_known(want);
	setup(&s, NULL);
	memcpy(s.c.host_pub, pub[1], CRYPTO_SIG_PUB_LEN);
	CHECK_EQ(OFFER(&s, 1), 0);
	CHECK_EQ(asked(&s, idx), 0);
	CHECK(!strcmp(slurp(), want));
	teardown(&s);
}

/* Key 0 known; 1 offered too, proved, then added; 2 never offered. */
TEST(learn)
{
	static const int one[] = { 1, -1 };
	char want[2 * TEXT_MAX];
	int idx[KEYS];
	struct side s;

	snprintf(want, sizeof(want), "%s\n# kept\n", line[0]);
	put_known(want);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 1);
	CHECK_EQ(idx[0], 1);

	/* Nothing is written before the proof. */
	CHECK(!strcmp(slurp(), want));
	CHECK_EQ(prove(&s, one, -1, false), 0);
	strcat(want, line[1]);
	strcat(want, "\n");
	CHECK(!strcmp(slurp(), want));

	/* A second list is refused. */
	CHECK_EQ(OFFER(&s, 0, 1), -EPROTO);
	teardown(&s);
}

/* Bad proofs, a refusal, a cut or long reply: nothing is added. */
TEST(bad_proofs)
{
	static const int one[] = { 1, -1 }, none[] = { -1 };
	uint8_t fail = SSH_MSG_REQUEST_FAILURE;
	char want[TEXT_MAX];
	int idx[KEYS];
	struct side s;

	snprintf(want, sizeof(want), "%s\n", line[0]);

	for (int i = 0; i < 4; i++) {
		put_known(want);
		setup(&s, NULL);
		CHECK_EQ(OFFER(&s, 0, 1), 0);
		CHECK_EQ(asked(&s, idx), 1);

		if (i == 0)
			CHECK_EQ(prove(&s, one, 0, false), 0);
		else if (i == 1)
			CHECK_EQ(prove(&s, none, -1, false), 0);
		else if (i == 2)
			CHECK_EQ(prove(&s, one, -1, true), 0);
		else
			CHECK_EQ(hostkeys_proved(&s.h, &s.c, &fail, 1), 0);

		CHECK(!strcmp(slurp(), want));
		teardown(&s);
	}

	/* Signed with another session ID. */
	put_known(want);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	memset(s.c.k.session_id, 0x11, sizeof(s.c.k.session_id));
	CHECK_EQ(prove(&s, one, -1, false), 0);
	CHECK(!strcmp(slurp(), want));
	teardown(&s);
}

/* No change to make, and what forbids one. */
TEST(not_updated)
{
	char want[2 * TEXT_MAX];
	struct buf dup, junk;
	int idx[KEYS];
	struct side s;

	snprintf(want, sizeof(want), "%s\n", line[0]);

	/* All known: nothing is asked. */
	put_known(want);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0), 0);
	CHECK_EQ(asked(&s, idx), 0);
	teardown(&s);

	/* UpdateHostKeys no; a key from GlobalKnownHostsFile; first contact. */
	for (int i = 0; i < 3; i++) {
		setup(&s, i ? NULL : "UpdateHostKeys no");

		if (i == 1)
			s.c.kh.at.file = s.cfg.global_known_hosts.path[0];

		if (i == 2)
			s.c.key = CONN_KEY_UNSAVED;

		CHECK_EQ(OFFER(&s, 0, 1), 0);
		CHECK_EQ(asked(&s, idx), 0);
		teardown(&s);
	}

	/* A key twice, a malformed blob: the list is not used. */
	buf_init(&dup, MSG_MAX);
	CHECK_EQ(kex_put_blob(&dup, pub[1], CRYPTO_SIG_PUB_LEN), 0);
	buf_init(&junk, MSG_MAX);
	CHECK_EQ(buf_put_u32(&junk, 3), 0);
	CHECK_EQ(buf_put_u8(&junk, 0), 0);

	for (int i = 0; i < 2; i++) {
		setup(&s, NULL);
		CHECK_EQ(offer(&s, (const int[]){ 0, 1, -1 }, i ? &junk : &dup),
			 0);
		CHECK_EQ(asked(&s, idx), 0);
		teardown(&s);
	}

	buf_free(&dup);
	buf_free(&junk);

	/*
	 * No ML-DSA key, only another type, or not the key this session
	 * used: the host's lines stay, the one that signed among them.
	 */
	snprintf(want, sizeof(want), "%s\n%s\n", line[0], line[2]);
	buf_init(&junk, MSG_MAX);
	CHECK_EQ(buf_put_u32(&junk, 19), 0);
	CHECK_EQ(buf_put_cstring(&junk, "ssh-ed25519"), 0);
	CHECK_EQ(buf_put_u32(&junk, 0), 0);

	for (int i = 0; i < 3; i++) {
		put_known(want);
		setup(&s, NULL);

		if (i == 0)
			CHECK_EQ(offer(&s, (const int[]){ -1 }, NULL), 0);
		else if (i == 1)
			CHECK_EQ(offer(&s, (const int[]){ -1 }, &junk), 0);
		else
			CHECK_EQ(OFFER(&s, 1, 2), 0);

		CHECK_EQ(asked(&s, idx), 0);
		CHECK(!strcmp(slurp(), want));
		teardown(&s);
	}

	buf_free(&junk);

	/* The host listed by a pattern too. */
	snprintf(want, sizeof(want), "%s\nexample.* %s\n", line[0],
		 line[2] + strlen(HOST " "));
	put_known(want);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 0);
	CHECK(!strcmp(slurp(), want));
	teardown(&s);
}

/*
 * A key just added at first contact may be updated too. New keys go to
 * the first user file; from the others the host's old lines only go.
 */
TEST(added_and_files)
{
	static const int one[] = { 1, -1 };
	char text[2 * TEXT_MAX];
	int idx[KEYS];
	struct side s;

	put_known("");
	snprintf(text, sizeof(text), "%s\n", line[2]);
	put_file(known2, text);
	setup(&s, NULL);
	s.c.key = CONN_KEY_ADDED;
	s.c.kh.at.file = NULL;
	memcpy(s.c.host_pub, pub[1], CRYPTO_SIG_PUB_LEN);
	CHECK_EQ(OFFER(&s, 1), 0);
	CHECK_EQ(asked(&s, idx), 1);
	CHECK_EQ(prove(&s, one, -1, false), 0);
	snprintf(text, sizeof(text), "%s\n", line[1]);
	CHECK(!strcmp(slurp(), text));
	CHECK(!strcmp(slurp_file(known2), ""));
	teardown(&s);
}

/* Key 2 is only to go, and in the second file: it stays. */
static void remove_second(void)
{
	char text[2 * TEXT_MAX];
	int idx[KEYS];
	struct side s;

	snprintf(text, sizeof(text), "%s\n%s\n", line[0], line[2]);
	put_file(known2, text);
	setup(&s, NULL);
	s.c.kh.at.file = s.cfg.user_known_hosts.path[1];
	CHECK_EQ(OFFER(&s, 0), 0);
	CHECK_EQ(asked(&s, idx), 0);
	CHECK(!strcmp(slurp_file(known2), text));
	teardown(&s);
}

/*
 * The server has key 1 now, and not key 2 any more, which only the second
 * file has: that one goes only once the first file has the new one.
 */
static void rotate_second(const char *first)
{
	static const int one[] = { 1, -1 };
	char text[2 * TEXT_MAX];
	int idx[KEYS];
	struct side s;

	snprintf(text, sizeof(text), "%s\n%s\n", line[0], line[2]);
	put_file(known2, text);
	setup(&s, NULL);
	s.c.kh.at.file = s.cfg.user_known_hosts.path[1];
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 1);
	CHECK_EQ(prove(&s, one, -1, false), 0);
	CHECK(!strcmp(slurp(), first));
	CHECK(!strcmp(slurp_file(known2), text));
	teardown(&s);
}

/* A file that is not there, as known_hosts2 mostly is not, is no matter. */
TEST(second_file_missing)
{
	char known3[PATH_SIZE], text[2 * TEXT_MAX];
	static const int one[] = { 1, -1 };
	struct config_files *f;
	int idx[KEYS];
	struct side s;

	snprintf(text, sizeof(text), "%s\n", line[0]);
	put_known(text);
	snprintf(known3, sizeof(known3), "%s/known3", dir);
	snprintf(text, sizeof(text), "%s\n", line[2]);
	put_file(known3, text);
	setup(&s, NULL);
	f = &s.cfg.user_known_hosts;
	f->path[f->n++] = strdup(known3);
	listen_in();
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 1);
	CHECK_EQ(prove(&s, one, -1, false), 0);
	CHECK(!strstr(heard(), "cannot update"));
	snprintf(text, sizeof(text), "%s\n%s\n", line[0], line[1]);
	CHECK(!strcmp(slurp(), text));
	CHECK(access(known2, F_OK));
	CHECK(!strcmp(slurp_file(known3), ""));
	teardown(&s);
	unlink(known3);
}

TEST(first_file_fails)
{
	char old[PATH_SIZE + sizeof(".old")];
	glob_t files;

	/* None is there, and none is made. */
	unlink(known);
	rotate_second("");
	CHECK(access(known, F_OK));

	/* The one there cannot be replaced, as it cannot be kept. */
	snprintf(old, sizeof(old), "%s.old", known);
	unlink(old);
	CHECK_EQ(mkdir(old, 0700), 0);
	put_file(known, "# mine\n");
	listen_in();
	rotate_second("# mine\n");
	CHECK(strstr(heard(), "cannot update the host keys of " HOST));
	CHECK_EQ(rmdir(old), 0);

	/* Nor does the new one stay beside it. */
	snprintf(old, sizeof(old), "%s.*", known);
	CHECK_EQ(glob(old, 0, NULL, &files), GLOB_NOMATCH);
	globfree(&files);

	/* Nor is a key that is only to go taken from the others then. */
	unlink(known);
	remove_second();
}

/* A known_hosts that is kept elsewhere and linked to is left alone. */
TEST(links)
{
	char real[PATH_SIZE], text[2 * TEXT_MAX];
	static const int one[] = { 1, -1 };
	struct stat st;
	int idx[KEYS];
	struct side s;

	/* The first: then nothing is changed. */
	snprintf(real, sizeof(real), "%s/real", dir);
	put_file(real, "# mine\n");
	unlink(known);
	CHECK_EQ(symlink(real, known), 0);
	rotate_second("# mine\n");
	CHECK(!lstat(known, &st) && S_ISLNK(st.st_mode));

	/* The second: the first is updated. */
	unlink(known);
	snprintf(text, sizeof(text), "%s\n", line[0]);
	put_known(text);
	snprintf(text, sizeof(text), "%s\n", line[2]);
	put_file(real, text);
	CHECK_EQ(symlink(real, known2), 0);
	setup(&s, NULL);
	listen_in();
	CHECK_EQ(OFFER(&s, 0, 1), 0);
	CHECK_EQ(asked(&s, idx), 1);
	CHECK_EQ(prove(&s, one, -1, false), 0);
	CHECK(!strstr(heard(), "cannot update"));
	CHECK(!lstat(known2, &st) && S_ISLNK(st.st_mode));
	CHECK(!strcmp(slurp_file(real), text));
	snprintf(text, sizeof(text), "%s\n%s\n", line[0], line[1]);
	CHECK(!strcmp(slurp(), text));
	teardown(&s);
	unlink(known2);
}

/* An old key goes without a proof, as nothing is added. */
TEST(remove)
{
	char text[2 * TEXT_MAX];
	int idx[KEYS];
	struct side s;

	snprintf(text, sizeof(text), "%s\n%s\n", line[0], line[2]);
	put_known(text);
	setup(&s, NULL);
	CHECK_EQ(OFFER(&s, 0), 0);
	CHECK_EQ(asked(&s, idx), 0);
	snprintf(text, sizeof(text), "%s\n", line[0]);
	CHECK(!strcmp(slurp(), text));
	teardown(&s);
}

int main(void)
{
	uint8_t seed[CRYPTO_SIG_PRIV_LEN];

	/* The warnings bad proofs give are expected. */
	log_set_level(LOG_ERR);
	test_tmpdir(dir, sizeof(dir), "test_hostkeys");

	if (crypto_init())
		return EXIT_FAILURE;

	snprintf(known, sizeof(known), "%s/known_hosts", dir);
	snprintf(known2, sizeof(known2), "%s/known_hosts2", dir);
	snprintf(global, sizeof(global), "%s/global", dir);

	for (int i = 0; i < KEYS; i++) {
		CHECK_EQ(crypto_sig_key_generate(&priv[i], seed, sizeof(seed)),
			 0);
		CHECK_EQ(crypto_sig_key_public(priv[i], pub[i],
					       CRYPTO_SIG_PUB_LEN), 0);
		CHECK_EQ(kh_entry(line[i], HOST, pub[i], false), 0);
	}

	mem_wipe(seed, sizeof(seed));
	RUN(learn);
	RUN(two_names);
	RUN(bad_proofs);
	RUN(not_updated);
	RUN(remove);
	RUN(added_and_files);
	RUN(second_file_missing);
	RUN(first_file_fails);
	RUN(links);

	for (int i = 0; i < KEYS; i++)
		crypto_sig_key_free(priv[i]);

	crypto_exit();

	return test_result();
}
