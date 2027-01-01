// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/hostkey.h"
#include "client/knownhosts.h"
#include "util/mem.h"

/* Hashed names from Python's hmac, salt 00 01 ... 13. */
#define SALT		"|1|AAECAwQFBgcICQoLDA0ODxAREhM=|"
#define HASHED		SALT "nnUK16ANsXd3hL31YfAkGOluSjU="
#define HASHED_PORT	SALT "Wgcx+Fm+LmaWwC7rQ80eIf2uHe0="

/* A line with no entry. */
#define NONE(s, ret)	{ s, ret, KH_PLAIN, NULL, NULL, NULL }

/* A port that is listed with the name in brackets. */
#define OTHER_PORT	2222
/* The longest pattern OpenSSH's match_pattern_list() takes. */
#define OPENSSH_PATTERN_MAX	1022

/* The two keys' places in put_keys() text. */
#define KA		"\x01"
#define KB		"\x02"
/* What put_long() makes long: names, each with a comma, and blanks. */
#define NAMES		"\x03"
#define BLANKS		"\x04"
#define T		"ssh-mldsa44-ed25519 "

/* Test files and paths, and how many paths put_file() keeps. */
#define FILE_MAX	16384
#define PATH_SIZE	(DIR_SIZE + 64)
#define PATHS		4
/* The most that a test lets a file grow to, in bytes. */
#define FILE_LIMIT	65536
/* How often a signal comes that ends a read. */
#define TICK_USEC	10000
#define DIR_SIZE	TEST_DIR_MAX

/* Modes the writer makes, and others for files it is given. */
#define FILE_MODE	0600
#define DIR_MODE	0700
#define SHARED_MODE	0644
#define READ_ONLY	0400
#define MODE_BITS	07777
/* A line, then two, as written. */
#define TWO_LINES	(2 * KH_ENTRY_MAX)
/* A hashed name: magic, salt, a bar, the hash. */
#define HASH_MAGIC	"|1|"
#define HASH_B64_LEN	(BASE64_SIZE(CRYPTO_HMAC_SHA1_LEN) - 1)
#define HASHED_LEN	(sizeof(HASH_MAGIC) - 1 + HASH_B64_LEN + 1 + \
			 HASH_B64_LEN)

/* One byte past the longest host name and key type. */
#define HOST_TOO_LONG	(KH_HOST_MAX + 1)
#define TYPE_TOO_LONG	(SSH_NAME_MAX + 1)

TEST(parse_line)
{
	static const struct {
		const char *s;
		int ret;
		enum kh_marker marker;
		const char *hosts, *type, *key;
	} cases[] = {
		NONE("", 0),
		NONE("   \t", 0),
		NONE("# a comment", 0),
		NONE("  #x y z", 0),
		{ "h t k", 1, KH_PLAIN, "h", "t", "k" },
		{ "h,g t k comment words", 1, KH_PLAIN, "h,g", "t", "k" },
		{ "\th \t t  k\r", 1, KH_PLAIN, "h", "t", "k" },
		{ "@revoked * t k", 1, KH_REVOKED, "*", "t", "k" },
		{ "@cert-authority *.a t k", 1, KH_CA, "*.a", "t", "k" },
		{ "@revoked @x,h t AAAA", 1, KH_REVOKED, "@x,h", "t", "AAAA" },
		/* All up to the key, as the marker may go on. */
		{ "@revoke * t AAAA c AAAA", 1, KH_UNKNOWN, "@revoke *", "t",
		  "AAAA" },
		{ " @  a b " T "k", 1, KH_UNKNOWN, "@  a b",
		  KEX_HOST_KEY_ALG, "k" },
		{ "@revoked @revoked * t AAAA", 1, KH_UNKNOWN,
		  "@revoked @revoked *", "t", "AAAA" },
		{ "@x @cert-authority * t AAAA", 1, KH_UNKNOWN,
		  "@x @cert-authority *", "t", "AAAA" },
		NONE("@revoke * t k", -EBADMSG),
		NONE("@revoke", -EBADMSG),
		NONE("@revoked", -EBADMSG),
		NONE("@revoked * t", -EBADMSG),
		NONE("h", -EBADMSG),
		NONE("h t", -EBADMSG),
		NONE("h t\r", -EBADMSG),
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *s = cases[i].s;
		struct kh_line l;

		CHECK_EQ(kh_parse_line(s, strlen(s), &l), cases[i].ret);

		if (cases[i].ret != 1)
			continue;

		CHECK_EQ(l.marker, cases[i].marker);
		CHECK_EQ(l.hosts_len, strlen(cases[i].hosts));
		CHECK_MEM(l.hosts, cases[i].hosts, l.hosts_len);
		CHECK_EQ(l.type_len, strlen(cases[i].type));
		CHECK_MEM(l.type, cases[i].type, l.type_len);
		CHECK_EQ(l.key_len, strlen(cases[i].key));
		CHECK_MEM(l.key, cases[i].key, l.key_len);
	}
}

TEST(name)
{
	char name[KH_NAME_MAX + 1], longest[HOST_TOO_LONG + 1];

	CHECK_EQ(kh_name(name, "Example.COM", KH_DEFAULT_PORT), 0);
	CHECK(!strcmp(name, "example.com"));
	CHECK_EQ(kh_name(name, "example.com", OTHER_PORT), 0);
	CHECK(!strcmp(name, "[example.com]:2222"));
	CHECK_EQ(kh_name(name, "fe80::1%eth0", KH_PORT_MAX), 0);
	CHECK(!strcmp(name, "[fe80::1%eth0]:65535"));

	memset(longest, 'a', KH_HOST_MAX);
	longest[KH_HOST_MAX] = '\0';
	CHECK_EQ(kh_name(name, longest, KH_PORT_MAX), 0);
	CHECK_EQ(strlen(name), KH_NAME_MAX);
	longest[KH_HOST_MAX] = 'a';
	longest[HOST_TOO_LONG] = '\0';
	CHECK_EQ(kh_name(name, longest, KH_DEFAULT_PORT), -EINVAL);

	CHECK_EQ(kh_name(name, "", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a", 0), -EINVAL);
	CHECK_EQ(kh_name(name, "a", KH_PORT_MAX + 1), -EINVAL);
	CHECK_EQ(kh_name(name, "a b", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a,b", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a*", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "|1|x", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a\n", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "\xc3\xa6", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a\x7f", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a[", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a]", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a\\", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "a#", KH_DEFAULT_PORT), -EINVAL);
	CHECK_EQ(kh_name(name, "@a", KH_DEFAULT_PORT), -EINVAL);
}

TEST(match_hosts)
{
	static const struct {
		const char *hosts, *name;
		enum kh_match m;
	} cases[] = {
		{ "example.com", "example.com", KH_LITERAL },
		{ "Example.Com", "example.com", KH_LITERAL },
		{ "example.co", "example.com", KH_NO_MATCH },
		{ "example.comm", "example.com", KH_NO_MATCH },
		{ "a,example.com,b", "example.com", KH_LITERAL },
		{ "a,b", "example.com", KH_NO_MATCH },
		{ "*.com", "example.com", KH_PATTERN },
		{ "*.com,example.com", "example.com", KH_LITERAL },
		{ "example.com,*.com", "example.com", KH_LITERAL },
		{ "exampl?.com", "example.com", KH_PATTERN },
		{ "*", "[example.com]:2222", KH_PATTERN },
		{ "!example.com,*.com", "example.com", KH_NO_MATCH },
		{ "*.com,!example.com", "example.com", KH_NO_MATCH },
		{ "*.com,!other.com", "example.com", KH_PATTERN },
		{ "!other.com", "example.com", KH_NO_MATCH },
		{ "[example.com]:2222", "[example.com]:2222", KH_LITERAL },
		{ "example.com", "[example.com]:2222", KH_NO_MATCH },
		{ "[example.com]:2222", "example.com", KH_NO_MATCH },
		{ "[*.com]:2222", "[example.com]:2222", KH_PATTERN },
		{ "a*b*c", "axbybzc", KH_PATTERN },
		{ "a*b*c", "axbybzcd", KH_NO_MATCH },
		{ "*a", "aaa", KH_PATTERN },
		{ "a*", "a", KH_PATTERN },
		{ "**", "a", KH_PATTERN },
		{ "?", "", KH_NO_MATCH },
		{ "", "a", KH_NO_MATCH },
		{ ",,", "a", KH_NO_MATCH },
		{ "!", "a", KH_NO_MATCH },
		{ "a,", "a", KH_LITERAL },
		{ HASHED, "example.com", KH_LITERAL },
		{ HASHED, "example.org", KH_NO_MATCH },
		{ HASHED_PORT, "[example.com]:2222", KH_LITERAL },
		{ HASHED_PORT, "example.com", KH_NO_MATCH },
		/* A hashed name is the whole field. */
		{ HASHED ",example.com", "example.com", KH_NO_MATCH },
		{ "|2|AAECAwQFBgcICQoLDA0ODxAREhM=|"
		  "nnUK16ANsXd3hL31YfAkGOluSjU=", "example.com", KH_NO_MATCH },
		{ SALT, "example.com", KH_NO_MATCH },
		{ "|1|AAECAwQFBgcICQoLDA0ODxAREhM=", "example.com",
		  KH_NO_MATCH },
		{ "|1|AAECAwQFBgcICQoLDA0ODxAR|nnUK16ANsXd3hL31YfAkGOluSjU=",
		  "example.com", KH_NO_MATCH },
		{ SALT "nnUK16ANsXd3hL31YfAkGOluSjU", "example.com",
		  KH_NO_MATCH },
		{ "|1", "example.com", KH_NO_MATCH },
		{ "|x,example.com", "example.com", KH_NO_MATCH },
		/* The last character changed. */
		{ SALT "nnUK16ANsXd3hL31YfAkGOluSjQ=", "example.com",
		  KH_NO_MATCH },
		{ SALT "nnUK16ANsXd3hL31YfAkGOluSjU=x", "example.com",
		  KH_NO_MATCH },
		/* Python's hash with a salt of 16 bytes, not 20. */
		{ "|1|AAECAwQFBgcICQoLDA0ODw==|WUsirEoKqUFIgxenWq6ntO/wUUg=",
		  "example.com", KH_NO_MATCH },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *h = cases[i].hosts;
		enum kh_match m;
		char *copy;

		copy = malloc(strlen(h) + 1);

		/* An exact-size copy, so ASan sees any overread. */
		CHECK(copy);

		if (!copy)
			continue;

		memcpy(copy, h, strlen(h));
		m = kh_match_hosts(copy, strlen(h), cases[i].name);
		if (m != cases[i].m)
			fprintf(stderr, "case %zu: %s against %s: %d\n", i,
				cases[i].name, h, m);

		CHECK_EQ(m, cases[i].m);
		free(copy);
	}
}

/* A pattern too long for OpenSSH matches nothing in its list. */
TEST(long_pattern)
{
	static const char first[] = "example.com,";
	char hosts[sizeof(first) + OPENSSH_PATTERN_MAX];
	size_t n = strlen(first);

	memset(hosts, 'a', sizeof(hosts));
	memcpy(hosts, first, n);
	CHECK_EQ(kh_match_hosts(hosts, n + OPENSSH_PATTERN_MAX, "example.com"),
		 KH_LITERAL);
	CHECK_EQ(kh_match_hosts(hosts, n + OPENSSH_PATTERN_MAX + 1,
				"example.com"), KH_NO_MATCH);
}

/* Made by mkdtemp() in main(). */
static char dir[DIR_SIZE];
static uint8_t key_a[CRYPTO_SIG_PUB_LEN], key_b[CRYPTO_SIG_PUB_LEN];
static uint8_t key_c[CRYPTO_SIG_PUB_LEN];
static char b64_a[HOSTKEY_BASE64_SIZE], b64_b[HOSTKEY_BASE64_SIZE];
static char b64_c[HOSTKEY_BASE64_SIZE];

/* Write @text to the file @name in the test directory; its path. */
static const char *put_file(const char *name, const char *text, size_t len)
{
	static char path[PATHS][PATH_SIZE];
	static unsigned int next;
	char *p;
	FILE *f;

	p = path[next++ % ARRAY_SIZE(path)];
	snprintf(p, sizeof(path[0]), "%s/%s", dir, name);
	f = fopen(p, "w");
	CHECK(f);

	if (f) {
		CHECK_EQ(fwrite(text, 1, len, f), len);
		CHECK_EQ(fclose(f), 0);
	}

	return p;
}

/* The whole of @path, NUL-terminated, in a static buffer. */
static const char *slurp(const char *path)
{
	static char text[2 * KH_LINE_MAX];
	FILE *f = fopen(path, "r");
	size_t n = 0;

	CHECK(f);

	if (f) {
		n = fread(text, 1, sizeof(text) - 1, f);
		fclose(f);
	}

	text[n] = '\0';

	return text;
}

static bool same_files(const char *a, const char *b)
{
	static char text[2 * KH_LINE_MAX];

	strcpy(text, slurp(a));

	return !strcmp(text, slurp(b));
}

/* The same, with KA and KB in @fmt replaced by the two keys. */
static const char *put_keys(const char *name, const char *fmt)
{
	char text[FILE_MAX];
	size_t n = 0;

	for (const char *c = fmt; *c && n < sizeof(text) - HOSTKEY_BASE64_SIZE;
	     c++) {
		if (*c == KA[0] || *c == KB[0]) {
			const char *k = *c == KA[0] ? b64_a : b64_b;

			memcpy(text + n, k, strlen(k));
			n += strlen(k);
		} else {
			text[n++] = *c;
		}
	}

	return put_file(name, text, n);
}

/* The line @needle starts on in @text, after any newlines it starts with. */
static unsigned long line_of(const char *text, const char *needle)
{
	const char *at = strstr(text, needle);
	unsigned long line = 1;

	CHECK(at);

	if (!at)
		return 0;

	at += strspn(needle, "\n");
	for (const char *c = text; c < at; c++)
		line += *c == '\n';

	return line;
}

static struct kh_result check(const char *file, const char *name,
			      const uint8_t *pub)
{
	struct kh_result r;

	kh_result_init(&r);
	CHECK_EQ(kh_check_file(file, name, NULL, pub, &r), 0);

	return r;
}

TEST(check_file)
{
	const char *f, *fmt;
	struct kh_result r;

	/* Missing, empty, other hosts. */
	r = check("/nonexistent/known_hosts", "h", key_a);
	CHECK_EQ(r.status, KH_NEW);
	r = check(put_file("empty", "", 0), "h", key_a);
	CHECK_EQ(r.status, KH_NEW);
	CHECK(!r.other);
	f = put_keys("others", "g " T KA "\n*.x " T KA "\n!h,* " T KA "\n");
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_NEW);

	/* Known by name, by pattern, by hash; a later line also counts. */
	fmt = "# comment\n\ng " T KB "\nh " T KA " comment\n";
	f = put_keys("known", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK(r.at.file == f);
	CHECK_EQ(r.at.line, line_of(fmt, "h " T KA));
	CHECK(r.literal);
	fmt = "h* " T KA "\nh " T KA "\n";
	f = put_keys("pattern", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, "h* "));
	CHECK(!r.literal);
	f = put_keys("hashed", HASHED " " T KA "\n");
	r = check(f, "example.com", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK(r.literal);

	/* Changed, unless the key is also listed, before or after. */
	fmt = "x " T KA "\nh " T KB "\n";
	f = put_keys("changed", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_CHANGED);
	CHECK_EQ(r.at.line, line_of(fmt, "h " T KB));
	CHECK_MEM(r.known, key_b, sizeof(key_b));
	fmt = "h " T KB "\nh " T KB "\n";
	f = put_keys("changed2", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_CHANGED);
	CHECK_EQ(r.at.line, line_of(fmt, "h " T KB));
	fmt = "h " T KB "\nh " T KA "\n";
	f = put_keys("rotated", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, "h " T KA));
	fmt = "h " T KA "\nh " T KB "\n";
	f = put_keys("rotated2", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, "h " T KA));

	/* Revoked outweighs known; another key's revocation is no matter. */
	fmt = "h " T KA "\n@revoked * " T KA "\n";
	f = put_keys("revoked", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_REVOKED_KEY);
	CHECK_EQ(r.at.line, line_of(fmt, "@revoked"));
	fmt = "@revoked h " T KA "\n@revoked * " T KA "\n";
	f = put_keys("revoked1", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_REVOKED_KEY);
	CHECK_EQ(r.at.line, line_of(fmt, "@revoked h"));
	f = put_keys("revoked2", "@revoked * " T KB "\nh " T KA "\n");
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	f = put_keys("revoked3", "@revoked g " T KA "\nh " T KA "\n");
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	fmt = "@revoked * " T KA "\nh " T KB "\n";
	f = put_keys("revoked4", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_REVOKED_KEY);
	CHECK_EQ(r.at.line, line_of(fmt, "@revoked"));

	/* Certificate authorities are not taken as host keys. */
	f = put_keys("ca", "@cert-authority h " T KA "\n");
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_NEW);
	CHECK(!r.other);
}

/* A second name counts only for what is revoked. */
TEST(plain_name)
{
	static const struct {
		const char *text;
		enum kh_status status;
		unsigned long line;
	} t[] = {
		{ "[h]:2 " T KA "\n@revoked h " T KA "\n", KH_REVOKED_KEY, 2 },
		{ "@revoked h* " T KA "\n[h]:2 " T KA "\n", KH_REVOKED_KEY, 1 },
		{ "@revoked h,![h]:2 " T KA "\n", KH_REVOKED_KEY, 1 },
		{ "@revoked h " T KB "\n[h]:2 " T KA "\n", KH_KNOWN, 2 },
		{ "@revoked [h]:3 " T KA "\n", KH_NEW, 0 },
		{ "@cert-authority h " T KA "\n", KH_NEW, 0 },
		{ "h " T KA "\nh " T KB "\n", KH_NEW, 0 },
		{ "h ssh-ed25519 AAAA\n", KH_NEW, 0 },
	};
	struct kh_result r;

	for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
		const char *f = put_keys("plain", t[i].text);

		kh_result_init(&r);
		CHECK_EQ(kh_check_file(f, "[h]:2", "h", key_a, &r), 0);
		CHECK_EQ(r.status, t[i].status);
		CHECK_EQ(r.at.line, t[i].line);
		CHECK(!r.other);
	}
}

TEST(other_types)
{
	char type[TYPE_TOO_LONG + 1], text[sizeof(type) + sizeof("h  x\n")];
	const char *f, *fmt;
	struct kh_result r;

	fmt = "h ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n"
	      "h ecdsa-sha2-nistp256 AAAA\n";
	f = put_keys("other", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_NEW);
	CHECK(r.other);
	CHECK(!strcmp(r.other_type, "ssh-ed25519"));
	CHECK_EQ(r.other_at.line, line_of(fmt, "h ssh-ed25519"));

	fmt = "@revoked h ssh-rsa AAAA\nh " T KB "\nh ssh-rsa AAAA\n";
	f = put_keys("other2", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_CHANGED);
	CHECK(r.other);
	CHECK(!strcmp(r.other_type, "ssh-rsa"));
	CHECK_EQ(r.other_at.line, line_of(fmt, "\nh ssh-rsa"));

	/* A long type name is cut. */
	memset(type, 'a', TYPE_TOO_LONG);
	type[TYPE_TOO_LONG] = '\0';
	snprintf(text, sizeof(text), "h %s x\n", type);
	f = put_file("other3", text, strlen(text));
	r = check(f, "h", key_a);
	CHECK(r.other);
	CHECK_EQ(strlen(r.other_type), SSH_NAME_MAX);
}

/* The same as put_keys(), with @size bytes or more for NAMES and BLANKS. */
static const char *put_long(const char *name, const char *fmt, size_t size)
{
	static char text[2 * KH_LINE_MAX];
	size_t n = 0;

	for (const char *c = fmt; *c; c++) {
		size_t from = n;

		if (*c == KA[0] || *c == KB[0]) {
			n += sprintf(text + n, "%s",
				     *c == KA[0] ? b64_a : b64_b);
		} else if (*c == NAMES[0]) {
			for (unsigned int i = 0; n - from < size; i++)
				n += sprintf(text + n, "host%u.example.net,",
					     i);
		} else if (*c == BLANKS[0]) {
			memset(text + n, ' ', size);
			n += size;
		} else {
			text[n++] = *c;
		}
	}

	return put_file(name, text, n);
}

/* How long the lines are: around 16 KB, and near the longest. */
static const size_t sizes[] = { 1000, 16384, 70000, 1000000 };

/* All of a line counts, however long it is. */
TEST(long_lines)
{
	static const struct {
		const char *text;
		enum kh_status status;	/* of key_a */
		unsigned long line;
	} t[] = {
		{ "@revoked " NAMES "h " T KA "\nh " T KA "\n",
		  KH_REVOKED_KEY, 1 },
		{ "@revoked h " T KA " " NAMES "\nh " T KA "\n",
		  KH_REVOKED_KEY, 1 },
		{ "@revoked" BLANKS "h " T KA "\nh " T KA "\n",
		  KH_REVOKED_KEY, 1 },
		{ NAMES "h " T KB "\n", KH_CHANGED, 1 },
		{ "\n" NAMES "h " T KB, KH_CHANGED, 2 },
		{ NAMES "h " T KA "\n", KH_KNOWN, 1 },
		/* Not for h, and then one that is. */
		{ "*," NAMES "!h " T KB "\nh " T KA "\n", KH_KNOWN, 2 },
		{ NAMES "hx " T KB "\nh " T KA "\n", KH_KNOWN, 2 },
	};
	struct kh_result r;
	const char *f;

	for (size_t i = 0; i < ARRAY_SIZE(sizes); i++) {
		for (size_t j = 0; j < ARRAY_SIZE(t); j++) {
			f = put_long("long", t[j].text, sizes[i]);
			r = check(f, "h", key_a);
			CHECK_EQ(r.status, t[j].status);
			CHECK_EQ(r.at.line, t[j].line);
		}

		f = put_long("long", NAMES "h ssh-rsa AAAA\n", sizes[i]);
		r = check(f, "h", key_a);
		CHECK_EQ(r.status, KH_NEW);
		CHECK_EQ(r.other_at.line, 1);
	}
}

/* One byte more than there may be is an error: it may be for any host. */
TEST(longest_line)
{
	static char text[KH_LINE_MAX + 2];
	struct kh_result r;
	struct kh_scan sc;
	const char *f;
	bool changed;
	size_t n;

	kh_result_init(&r);
	n = snprintf(text, sizeof(text), "h %s%s", T, b64_a);
	memset(text + n, ' ', sizeof(text) - n);

	/* As the last line without a newline, and with one that is added. */
	f = put_file("longest", text, KH_LINE_MAX);
	CHECK_EQ(check(f, "h", key_a).status, KH_KNOWN);
	CHECK_EQ(kh_add(f, "g", key_b, false, NULL), 0);
	CHECK_EQ(check(f, "h", key_a).status, KH_KNOWN);
	CHECK_EQ(check(f, "g", key_b).at.line, 2);

	for (size_t size = KH_LINE_MAX + 1; size <= sizeof(text); size++) {
		f = put_file("longest", text, size);
		CHECK_EQ(kh_check_file(f, "other", NULL, key_a, &r), -EMSGSIZE);
		CHECK_EQ(kh_scan(&f, 1, "other", key_a, 1, &sc), -EMSGSIZE);
		CHECK_EQ(kh_replace(f, "h", key_b, 1, true, false, &changed),
			 -EMSGSIZE);
		CHECK(!changed);
		CHECK_EQ(strlen(slurp(f)), size);
		text[KH_LINE_MAX + 1] = '\n';
	}

	/* So one that never ends does not take all memory. */
	if (!test_failures)
		CHECK_EQ(kh_check_file("/dev/zero", "h", NULL, key_a, &r),
			 -EMSGSIZE);
}

static void no_op(int sig)
{
	(void)sig;
}

/* A read that fails in the middle of a line does not end it. */
TEST(read_cut_short)
{
	struct sigaction sa = { .sa_handler = no_op }, old;
	char line[KH_ENTRY_MAX], path[PATH_SIZE];
	/* Again and again, as the first may come before the read. */
	static const struct itimerval on = {
		.it_interval.tv_usec = TICK_USEC, .it_value.tv_usec = TICK_USEC,
	};
	static const struct itimerval off;
	struct kh_result r;
	int fd;

	kh_result_init(&r);
	CHECK_EQ(kh_entry(line, "h", key_a, false), 0);
	snprintf(path, sizeof(path), "%s/fifo", dir);
	CHECK_EQ(mkfifo(path, FILE_MODE), 0);
	fd = open(path, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK_EQ(write(fd, line, strlen(line)), (ssize_t)strlen(line));

	/* The pipe stays open, so the next read waits, until a signal. */
	CHECK_EQ(sigaction(SIGALRM, &sa, &old), 0);
	CHECK_EQ(setitimer(ITIMER_REAL, &on, NULL), 0);
	CHECK_EQ(kh_check_file(path, "h", NULL, key_a, &r), -EIO);
	CHECK_EQ(setitimer(ITIMER_REAL, &off, NULL), 0);
	CHECK_EQ(sigaction(SIGALRM, &old, NULL), 0);
	CHECK_EQ(r.status, KH_NEW);
	close(fd);
}

/* A letter, in the key's own type name and in its key. */
#define IN_NAME		6
#define IN_KEY		900

/* Ways in which the type and key of a line can be damaged. */
enum damage {
	NAME_LETTER,	/* another letter in the key's own type name */
	LOST_LETTER,
	DOUBLE_LETTER,
	NO_LETTER,	/* one that base64 does not have */
	CUT_KEY,
	SHORT_KEY,
	NO_KEY,
	CUT_TYPE,
	NOTHING,	/* only the host */
	TYPE_LETTER,
	TYPE_BLANK,
	NO_TYPE,
	DAMAGES,
};

/* The type and key @b64 of a line, with the damage @how. */
static const char *damaged(enum damage how, const char *b64)
{
	static char text[sizeof(T) + HOSTKEY_BASE64_SIZE + 1];
	char key[HOSTKEY_BASE64_SIZE + 1];
	const char *type = T;

	strcpy(key, b64);

	switch (how) {
	case NAME_LETTER:
		key[IN_NAME] = 'x';
		break;
	case LOST_LETTER:
		strcpy(key + IN_KEY, b64 + IN_KEY + 1);
		break;
	case DOUBLE_LETTER:
		strcpy(key + IN_KEY + 1, b64 + IN_KEY);
		break;
	case NO_LETTER:
		key[IN_KEY] = '!';
		break;
	case CUT_KEY:
		key[IN_KEY] = '\0';
		break;
	case SHORT_KEY:
		key[IN_NAME] = '\0';
		break;
	case NO_KEY:
		return KEX_HOST_KEY_ALG;
	case CUT_TYPE:
		return "ssh-mld";
	case NOTHING:
		return "";
	case TYPE_LETTER:
		type = "ssh-mldsa44-ed25518 ";
		break;
	case TYPE_BLANK:
		type = "ssh-mldsa44- ed25519 ";
		break;
	case NO_TYPE:
		type = "";
		break;
	case DAMAGES:
		break;
	}

	snprintf(text, sizeof(text), "%s%s", type, key);

	return text;
}

/* Look key A up for [h]:2, in the lines of @text. */
static struct kh_result check_port(const char *text)
{
	const char *f = put_file("damaged", text, strlen(text));
	struct kh_result r;

	kh_result_init(&r);
	CHECK_EQ(kh_check_file(f, "[h]:2", "h", key_a, &r), 0);

	return r;
}

/* A line with a damaged key still says that there was one. */
TEST(damaged_lines)
{
	char good[KH_ENTRY_MAX], text[3 * KH_ENTRY_MAX];
	struct kh_result r;

	CHECK_EQ(kh_entry(good, "[h]:2", key_a, false), 0);

	for (int i = 0; i < DAMAGES; i++) {
		bool says_ours = i != CUT_TYPE && i != NOTHING;

		snprintf(text, sizeof(text), "\n[h]:2 %s\r\n[h]:2 %s\n",
			 damaged(i, b64_a), damaged(i, b64_a));
		r = check_port(text);
		CHECK_EQ(r.status, KH_NEW);
		CHECK_EQ(r.damaged.line, 2);
		CHECK_EQ(r.damaged_pq.line, says_ours ? 2 : 0);
		CHECK(!r.damaged_revoked.file);
		CHECK(!r.other);

		/* Another line has the key. */
		snprintf(text, sizeof(text), "[h]:2 %s\n%s\n",
			 damaged(i, b64_a), good);
		r = check_port(text);
		CHECK_EQ(r.status, KH_KNOWN);
		CHECK_EQ(r.at.line, 2);

		/* Revoked, for the port and for the host without one. */
		for (int j = 0; j < 2; j++) {
			snprintf(text, sizeof(text), "%s\n@revoked %s %s\n",
				 good, j ? "h*" : "[h]:2", damaged(i, b64_b));
			r = check_port(text);
			CHECK_EQ(r.status, KH_KNOWN);
			CHECK_EQ(r.damaged_revoked.line, 2);
			CHECK(!r.damaged.file);
		}

		/* For another host, and a plain one without the port. */
		snprintf(text, sizeof(text), "@revoked [h]:3 %s\nh %s\n",
			 damaged(i, b64_a), damaged(i, b64_a));
		r = check_port(text);
		CHECK_EQ(r.status, KH_NEW);
		CHECK(!r.damaged.file && !r.damaged_revoked.file && !r.other);
	}
}

/* Lines that have no key of ours, damaged or not, and a CA's. */
TEST(not_damaged)
{
	static const char *const lines[] = {
		"@revoked h ssh-ed25519 AAAA\n", "@revoked h ssh-ed25519\n",
		"@revoked h ssh-mldsa44-ed25519x\n", "@revoked h ssh- AAAA\n",
		"@cert-authority h " T "AAAA\n",
		"@revoked\n", "#h " T "AAAA\n",
	};
	static const char *const types[] = {
		"h ssh-rsa\n", "h ssh- AAAA\n", "h ssh-mldsa44-ed2551 AAAA\n",
		"h ssh-mldsa44-ed25519x\n",
	};
	struct kh_result r;

	for (size_t i = 0; i < ARRAY_SIZE(lines); i++) {
		r = check(put_keys("sound", lines[i]), "h", key_a);
		CHECK_EQ(r.status, KH_NEW);
		CHECK(!r.damaged.file && !r.damaged_revoked.file && !r.other);
	}

	/* A plain one is known with that type, with a key or without. */
	for (size_t i = 0; i < ARRAY_SIZE(types); i++) {
		r = check(put_keys("type", types[i]), "h", key_a);
		CHECK_EQ(r.status, KH_NEW);
		CHECK(r.other && !r.damaged.file);
	}
}

/* A marker that is not known may be @revoked, whatever follows the name. */
TEST(unknown_marker)
{
	char hashed[KH_ENTRY_MAX], text[sizeof("@revokd ") + KH_ENTRY_MAX];
	static const char *const counts[] = {
		"@revokd h " T KA "\n", "@Revoked h " T KA "\n",
		"@ h " T KA "\n", "@revoked @revoked h " T KA "\n",
		"@cert-authority @x h " T KA "\n", "@revokd g,H* " T KA "\n",
		"@revokd h " T KB "\n", "@revokd h " T "AAAA\n",
		"@revokd h ssh-ed25519 AAAA\n", "@revokd h\n", "@revokd h",
		"@revokedx h " T KA "\n", "@cert-authorityx h " T KA "\n",
		/* In pieces, or two, and with a name that begins with @. */
		"@revo ked h " T KA "\n", "@revo ked h\n",
		"@ revoked h " T KA "\n",
		"@ re vok ed g,h ssh-ed25519 AAAA\n",
		"@revokd @x,h " T KA "\n", "@x,h " T KA "\n",
		"@revoked @revokd h " T KA "\n",
		"@revoked @cert-authority h " T KA "\n",
	};
	static const char *const not[] = {
		"@revokd g " T KA "\n", "@revokd !h,* " T KA "\n",
		"@revokd [h]:2 " T KA "\n", "@revokd\n", "@revoked @x\n",
		"#@revokd h " T KA "\n", "@cert-authority h " T KA "\n",
		"@revokd |1|h|h " T KA "\n",
		/* In the comment, and with no blank after the marker. */
		"@revokd g " T KA " h\n", "@revokd g " T "AAA h\n",
		"@revokd g ssh-ed25519 AAAA h\n", "@revokedh " T KA "\n",
	};
	struct kh_result r;
	const char *f;

	for (size_t i = 0; i < ARRAY_SIZE(counts); i++) {
		r = check(put_keys("marker", counts[i]), "h", key_a);
		CHECK_EQ(r.status, KH_NEW);
		CHECK_EQ(r.unknown.line, 1);
		CHECK(!r.damaged.file && !r.damaged_revoked.file && !r.other);
	}

	for (size_t i = 0; i < ARRAY_SIZE(not); i++) {
		r = check(put_keys("marker", not[i]), "h", key_a);
		CHECK_EQ(r.status, KH_NEW);
		CHECK(!r.unknown.file);
	}

	/* A hashed name, and a good line beside it. */
	for (int i = 0; i < 2; i++) {
		CHECK_EQ(kh_entry(hashed, i ? "g" : "h", key_a, true), 0);
		snprintf(text, sizeof(text), "@revokd %s\n", hashed);
		r = check(put_file("marker", text, strlen(text)), "h", key_a);
		CHECK_EQ(r.unknown.line, i ? 0 : 1);
	}

	/* A name that begins with @ is no marker after one. */
	r = check(put_keys("marker", "@revoked @x,h " T KA "\n"), "h", key_a);
	CHECK_EQ(r.status, KH_REVOKED_KEY);
	CHECK(!r.unknown.file);

	f = put_keys("marker", "h " T KA "\n@revokd h " T KB "\n@x h\n");
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.unknown.line, 2);

	/* On every port, if the line has none, as @revoked. */
	r = check_port("@revokd [h]:3\n@revokd h\n");
	CHECK_EQ(r.unknown.line, 2);
	r = check_port("@revokd [h]:2\n");
	CHECK_EQ(r.unknown.line, 1);
}

/* Wherever a letter is lost after the name, the line does not go unseen. */
TEST(lost_letters)
{
	char good[KH_ENTRY_MAX], text[sizeof("@revoked ") + KH_ENTRY_MAX];
	struct kh_result r;
	size_t at, len;

	CHECK_EQ(kh_entry(good, "h", key_a, false), 0);
	len = strlen(good);

	for (size_t i = strlen("h "); i < len; i++) {
		at = sprintf(text, "%.*s%s\n", (int)i, good, good + i + 1);
		r = check(put_file("lost", text, at), "h", key_a);
		CHECK_EQ(r.status, KH_NEW);
		CHECK(r.damaged.file);

		at = sprintf(text, "@revoked %.*s%s\n", (int)i, good,
			     good + i + 1);
		r = check(put_file("lost", text, at), "h", key_a);
		CHECK(r.damaged_revoked.file);
	}
}

/* Lines that are skipped do not stop the reading or its count. */
TEST(skipped_lines)
{
	static const char nul_start[] = "h\0 " T;
	size_t nul_len = sizeof(nul_start) - 1;
	char text[2 * HOSTKEY_BASE64_SIZE];
	const char *f, *fmt;
	struct kh_result r;

	fmt = "@foo h " T KA "\nh\nh " T "AAAA\nh " T KA "!\nh " T KA "\r\n"
	      "h " T KB;
	f = put_keys("bad", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, KA "\r"));
	r = check(f, "h", key_b);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, KB));

	/* A NUL ends nothing early: "h\0" is not "h". */
	memcpy(text, nul_start, nul_len);
	memcpy(text + nul_len, b64_a, strlen(b64_a));
	f = put_file("nul", text, nul_len + strlen(b64_a));
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_NEW);
}

TEST(read_errors)
{
	struct kh_result r;

	const char *f = put_file("unreadable", "", 0);

	kh_result_init(&r);
	CHECK_EQ(kh_check_file(dir, "h", NULL, key_a, &r), -EIO);
	CHECK_EQ(chmod(f, 0), 0);

	if (geteuid())
		CHECK_EQ(kh_check_file(f, "h", NULL, key_a, &r), -EACCES);
}

static mode_t mode_of(const char *path)
{
	struct stat st;

	CHECK_EQ(stat(path, &st), 0);

	return st.st_mode & MODE_BITS;
}

TEST(entry)
{
	char line[KH_ENTRY_MAX], want[KH_ENTRY_MAX];
	struct kh_line l;
	size_t n;

	CHECK_EQ(kh_entry(line, "[h]:2222", key_a, false), 0);
	snprintf(want, sizeof(want), "[h]:2222 %s%s", T, b64_a);
	CHECK(!strcmp(line, want));

	/* A hashed name matches only the name, with a new salt each time. */
	CHECK_EQ(kh_entry(line, "[h]:2222", key_a, true), 0);
	CHECK_EQ(kh_parse_line(line, strlen(line), &l), 1);
	CHECK_EQ(l.hosts_len, HASHED_LEN);
	CHECK_MEM(l.hosts, HASH_MAGIC, strlen(HASH_MAGIC));
	CHECK_EQ(kh_match_hosts(l.hosts, l.hosts_len, "[h]:2222"), KH_LITERAL);
	CHECK_EQ(kh_match_hosts(l.hosts, l.hosts_len, "h"), KH_NO_MATCH);
	CHECK(!strcmp(line + l.hosts_len, want + strlen("[h]:2222")));
	n = l.hosts_len;
	memcpy(want, line, n);
	CHECK_EQ(kh_entry(line, "[h]:2222", key_a, true), 0);
	CHECK(memcmp(line, want, n));

	/* The longest names, plain and with a port. */
	memset(want, 'a', HOST_TOO_LONG);
	want[KH_HOST_MAX] = '\0';
	CHECK_EQ(kh_entry(line, want, key_a, false), 0);
	CHECK_EQ(kh_entry(line, want, key_a, true), 0);
	want[KH_HOST_MAX] = 'a';
	want[HOST_TOO_LONG] = '\0';
	CHECK_EQ(kh_entry(line, want, key_a, false), -EINVAL);
	want[0] = '[';
	snprintf(want + HOST_TOO_LONG, sizeof(want) - HOST_TOO_LONG, "]:%u",
		 KH_PORT_MAX);
	CHECK_EQ(strlen(want), KH_NAME_MAX);
	CHECK_EQ(kh_entry(line, want, key_a, false), 0);
	want[1] = '[';
	CHECK_EQ(kh_entry(line, want, key_a, false), -EINVAL);
}

/* Names that kh_name() could not have made are not written. */
TEST(bad_names)
{
	char path[PATH_SIZE], line[KH_ENTRY_MAX];
	static const char *const bad[] = {
		"", "a\nb", "a\n* ssh-ed25519 AAAA\nb", "a b", "a\tb", "*",
		"a?", "!a", "a,b", "[a]b", "[a]", "[a]:", "[]:22", "[a]:0",
		"[a]:022", "[a]:65536", "[a]:123456", "[a]:22x", "[a]:-1",
		"[a:22", "[a]:2]:22", "|1|x", "#a", "@a", "a\\b", "a\x7f",
		"\xc3\xa6", "A", "example.COM", "[A]:2222", "[a]:22",
	};

	snprintf(path, sizeof(path), "%s/badnames", dir);
	CHECK_EQ(kh_add(path, "[a]:2222", key_a, false, NULL), 0);
	strcpy(line, slurp(path));

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		CHECK_EQ(kh_add(path, bad[i], key_a, false, NULL), -EINVAL);
		CHECK_EQ(kh_add(path, bad[i], key_a, true, NULL), -EINVAL);
	}

	CHECK(!strcmp(slurp(path), line));
}

TEST(add)
{
	char path[PATH_SIZE], sub[DIR_SIZE + sizeof("/ssh")], want[TWO_LINES];
	struct kh_result r;
	const char *f;

	/* A new file, mode 0600; the line reads back. */
	snprintf(path, sizeof(path), "%s/added", dir);
	CHECK_EQ(kh_add(path, "h", key_a, false, NULL), 0);
	CHECK_EQ(mode_of(path), FILE_MODE);
	snprintf(want, sizeof(want), "h %s%s\n", T, b64_a);
	CHECK(!strcmp(slurp(path), want));
	r = check(path, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK(r.literal);

	/* Appended, hashed; the first line stays. */
	CHECK_EQ(kh_add(path, "g", key_b, true, NULL), 0);
	CHECK(!strncmp(slurp(path), want, strlen(want)));
	r = check(path, "g", key_b);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(slurp(path), "\n" HASH_MAGIC));
	CHECK(r.literal);
	r = check(path, "h", key_b);
	CHECK_EQ(r.status, KH_CHANGED);

	/* A file without a final newline gets one first. */
	f = put_file("nonl", "# x", strlen("# x"));
	CHECK_EQ(chmod(f, SHARED_MODE), 0);
	CHECK_EQ(kh_add(f, "h", key_a, false, NULL), 0);
	snprintf(want, sizeof(want), "# x\nh %s%s\n", T, b64_a);
	CHECK(!strcmp(slurp(f), want));
	CHECK_EQ(mode_of(f), SHARED_MODE);
	f = put_file("one", "#", strlen("#"));
	CHECK_EQ(kh_add(f, "h", key_a, false, NULL), 0);

	/* "#", then the newline and line that follow "# x" in want. */
	CHECK(!strcmp(slurp(f) + 1, want + strlen("# x")));
	CHECK_EQ(slurp(f)[0], '#');
	f = put_file("nl", "# x\n", strlen("# x\n"));
	CHECK_EQ(kh_add(f, "h", key_a, false, NULL), 0);
	CHECK(!strcmp(slurp(f), want));

	/* The directory is made only if it is the one named. */
	snprintf(sub, sizeof(sub), "%s/ssh", dir);
	snprintf(path, sizeof(path), "%s/known_hosts", sub);
	CHECK_EQ(kh_add(path, "h", key_a, false, NULL), -ENOENT);
	CHECK_EQ(kh_add(path, "h", key_a, false, dir), -ENOENT);
	sub[strlen(sub) - 1] = '\0';
	CHECK_EQ(kh_add(path, "h", key_a, false, sub), -ENOENT);
	CHECK_EQ(access(sub, F_OK), -1);
	strcat(sub, "h");
	CHECK_EQ(kh_add(path, "h", key_a, false, sub), 0);
	CHECK_EQ(mode_of(sub), DIR_MODE);
	CHECK_EQ(mode_of(path), FILE_MODE);
	snprintf(path, sizeof(path), "%s/x/known_hosts", sub);
	CHECK_EQ(kh_add(path, "h", key_a, false, sub), -ENOENT);

	/* Not writable; a name too long for a line. */
	f = put_file("readonly", "", 0);
	CHECK_EQ(chmod(f, READ_ONLY), 0);

	if (geteuid())
		CHECK_EQ(kh_add(f, "h", key_a, false, NULL), -EACCES);

	memset(want, 'a', KH_NAME_MAX + 1);
	want[KH_NAME_MAX + 1] = '\0';
	CHECK_EQ(kh_add(path, want, key_a, false, NULL), -EINVAL);
}

/* Scan @file for "example.com" with the @n keys at @keys. */
static struct kh_scan scan(const char *file, const uint8_t *const *keys,
			   size_t n)
{
	uint8_t k[KH_UPDATE_KEYS_MAX][CRYPTO_SIG_PUB_LEN];
	struct kh_scan sc;

	for (size_t i = 0; i < n; i++)
		memcpy(k[i], keys[i], CRYPTO_SIG_PUB_LEN);

	CHECK_EQ(kh_scan(&file, 1, "example.com", k[0], n, &sc), 0);

	return sc;
}

/*
 * What a host key update finds: offered keys listed for the host
 * alone, the host's ML-DSA keys not offered, and what forbids it.
 */
TEST(scan)
{
	const uint8_t *ab[] = { key_a, key_b }, *b[] = { key_b };
	uint8_t many[KH_UPDATE_KEYS_MAX + 1][CRYPTO_SIG_PUB_LEN];
	static const char *const complex[] = {
		"example.* " T KA "\n",
		"example.com,example.org " T KA "\n",
		"@revoked example.com " T KB "\n",
		"@cert-authority example.com " T KB "\n",
		"@revokd example.com " T KB "\n",
		/* An offered key revoked for another name, or maybe. */
		"@revoked example.org " T KA "\n",
		"@revokd example.org " T KA "\n",
		"@ revoked example.org " T KA "\n",
		/* A key to be removed, which another name has too. */
		"example.com " T KA "\nexample.org " T KA "\n",
	};
	const char *f, *none = "/nonexistent";
	struct kh_scan sc;

	f = put_keys("scan", "# x\nexample.com " T KA "\n"
		     "example.com ssh-ed25519 AAAA\n" HASHED " " T KB "\n");
	sc = scan(f, ab, 2);
	CHECK(sc.listed[0] && sc.listed[1] && !sc.n_old && !sc.complex);
	sc = scan(f, b, 1);
	CHECK(sc.listed[0] && !sc.complex);
	CHECK_EQ(sc.n_old, 1);
	CHECK_MEM(sc.old[0], key_a, sizeof(key_a));

	/* An old key twice is one. */
	f = put_keys("scan", "example.com " T KA "\nexample.com " T KA "\n");
	sc = scan(f, b, 1);
	CHECK_EQ(sc.n_old, 1);

	for (size_t i = 0; i < ARRAY_SIZE(complex); i++) {
		f = put_keys("scan", complex[i]);
		sc = scan(f, ab + (i == ARRAY_SIZE(complex) - 1), 1);
		CHECK(sc.complex);
	}

	/* An offered key that another name has, too, is as good as any. */
	f = put_keys("scan", "example.com " T KA "\nexample.org " T KA "\n"
			     "example.org " T KB "\n"
			     "@cert-authority example.org " T KB "\n");
	sc = scan(f, ab, 2);
	CHECK(sc.listed[0] && !sc.listed[1] && !sc.n_old && !sc.complex);

	/* No file, and too many keys. */
	CHECK_EQ(kh_scan(&none, 1, "example.com", many[0], 1, &sc), 0);
	CHECK(!sc.listed[0] && !sc.complex);
	CHECK_EQ(kh_scan(&none, 1, "example.com", many[0], ARRAY_SIZE(many),
			 &sc), -E2BIG);
}

/* Replace "example.com"'s ML-DSA keys in @file with the @n at @keys. */
static bool replace(const char *file, const uint8_t *const *keys, size_t n,
		    bool add, bool hash)
{
	uint8_t k[KH_UPDATE_KEYS_MAX][CRYPTO_SIG_PUB_LEN];
	bool changed;

	for (size_t i = 0; i < n; i++)
		memcpy(k[i], keys[i], CRYPTO_SIG_PUB_LEN);

	CHECK_EQ(kh_replace(file, "example.com", k[0], n, add, hash,
			    &changed), 0);

	return changed;
}

/*
 * The host's old ML-DSA lines go, the new keys are added; all else
 * stays as it was, byte for byte, and the file keeps its mode, with
 * the old one kept as file.old.
 */
TEST(replace)
{
	const uint8_t *a[] = { key_a }, *bc[] = { key_b, key_c };
	char want[FILE_MAX], old[PATH_SIZE + sizeof(".old")];
	static char before[FILE_MAX];
	struct kh_result r;
	struct stat st;
	const char *f;
	bool changed;
	size_t n;

	f = put_keys("replace", "# kept\r\nexample.com " T KA "\n"
		     "example.org " T KA "\nexample.* " T KA "\n"
		     "example.com ssh-ed25519 AAAA\ngarbage\n"
		     "example.com " T KB "\n");
	CHECK_EQ(chmod(f, SHARED_MODE), 0);
	strcpy(before, slurp(f));
	snprintf(old, sizeof(old), "%s.old", f);
	unlink(old);

	/* Nothing to change: the file is left alone. */
	f = put_keys("replace", "example.com " T KA "\n");
	CHECK(!replace(f, a, 1, true, false));
	CHECK_EQ(access(old, F_OK), -1);

	f = put_file("replace", before, strlen(before));
	CHECK_EQ(chmod(f, SHARED_MODE), 0);
	CHECK(replace(f, bc, 2, true, false));
	snprintf(want, sizeof(want), "# kept\r\nexample.org %s%s\n"
		 "example.* %s%s\nexample.com ssh-ed25519 AAAA\ngarbage\n"
		 "example.com %s%s\nexample.com %s%s\n", T, b64_a, T, b64_a,
		 T, b64_b, T, b64_c);
	CHECK(!strcmp(slurp(f), want));
	CHECK_EQ(mode_of(f), SHARED_MODE);
	CHECK(!strcmp(slurp(old), before));
	r = check(f, "example.com", key_c);
	CHECK(r.status == KH_KNOWN && r.literal);

	/* Hashed: the hashed old line goes, the new one is hashed. */
	f = put_keys("replace", HASHED " " T KA "\n");
	CHECK(replace(f, bc + 1, 1, true, true));
	CHECK(!strncmp(slurp(f), HASH_MAGIC, strlen(HASH_MAGIC)));
	CHECK(!strstr(slurp(f), b64_a));
	r = check(f, "example.com", key_c);
	CHECK(r.status == KH_KNOWN && r.literal);

	/* Lines a scan does not take stay: another name with it, a marker. */
	f = put_keys("replace", "example.com,example.org " T KA "\n"
		     "@revoked example.com " T KA "\n");
	strcpy(before, slurp(f));
	CHECK(!replace(f, bc, 2, false, false));
	CHECK(!strcmp(slurp(f), before));

	/* Without adding, only removing. */
	f = put_keys("replace", "example.com " T KA "\n");
	n = strlen(slurp(f));
	CHECK(replace(f, bc, 2, false, false));
	CHECK(n && !slurp(f)[0]);

	/* No file: none is made. */
	snprintf(old, sizeof(old), "%s/none", dir);
	changed = true;
	CHECK_EQ(kh_replace(old, "example.com", key_b, 1, true, false,
			    &changed), -ENOENT);
	CHECK(!changed);
	CHECK(access(old, F_OK));

	/* A link, and what it leads to, stay as they are. */
	f = put_keys("replace", "example.com " T KA "\n");
	strcpy(before, slurp(f));
	CHECK_EQ(symlink(f, old), 0);
	CHECK_EQ(kh_replace(old, "example.com", key_b, 1, true, false,
			    &changed), -ELOOP);
	CHECK(!changed);
	CHECK(!lstat(old, &st) && S_ISLNK(st.st_mode));
	CHECK(!strcmp(slurp(f), before));
	unlink(old);
}

/* An update of the host's keys sees all of a line, and keeps all of it. */
TEST(update_long_lines)
{
	static const char *const complex[] = {
		NAMES "example.com " T KA "\n",
		"@revoked " NAMES "other " T KB "\n",
		"example.com " T KA "\n" NAMES "other " T KA "\n",
		"@revoked" BLANKS "example.com " T KA "\n",
	};
	const uint8_t *b[] = { key_b };
	const char *f, *kept;
	struct kh_scan sc;

	for (size_t i = 0; i < ARRAY_SIZE(sizes); i++) {
		for (size_t j = 0; j < ARRAY_SIZE(complex); j++) {
			f = put_long("scan", complex[j], sizes[i]);
			CHECK(scan(f, b, 1).complex);
		}

		f = put_long("scan", "example.com " T KA " " NAMES "\n",
			     sizes[i]);
		sc = scan(f, b, 1);
		CHECK(sc.n_old == 1 && !sc.complex);

		/* The old key goes, and another host's line stays. */
		f = put_long("replace", "example.com " T KA " " NAMES "\n"
			     NAMES "other " T KA "\n", sizes[i]);
		CHECK(replace(f, b, 1, false, false));
		kept = put_long("kept", NAMES "other " T KA "\n", sizes[i]);
		CHECK(same_files(f, kept));
	}
}

/* What is said of a key that goes names the line it was on. */
TEST(replace_says_line)
{
	char want[PATH_SIZE], out[2 * PATH_SIZE];
	const uint8_t *b[] = { key_b };
	FILE *tmp = tmpfile();
	const char *f;
	int saved;
	size_t n;

	f = put_keys("replace", "# x\n\nexample.com " T KA "\n");
	saved = dup(STDERR_FILENO);
	CHECK(tmp && saved >= 0);
	fflush(stderr);
	CHECK(dup2(fileno(tmp), STDERR_FILENO) >= 0);
	replace(f, b, 1, false, false);
	fflush(stderr);
	CHECK(dup2(saved, STDERR_FILENO) >= 0);
	close(saved);
	rewind(tmp);
	n = fread(out, 1, sizeof(out) - 1, tmp);
	out[n] = '\0';
	fclose(tmp);
	snprintf(want, sizeof(want), "%s:3: removed ", f);
	CHECK(strstr(out, want));
}

/* A full disk, here a limit on files: the old file stays, whole. */
TEST(replace_cut_short)
{
	struct rlimit old, small;
	const char *f, *kept;
	bool changed = true;

	f = put_long("replace", "example.com " T KA "\n" NAMES "other " T KA
		     "\n", 2 * FILE_LIMIT);
	kept = put_long("kept", "example.com " T KA "\n" NAMES "other " T KA
			"\n", 2 * FILE_LIMIT);
	CHECK_EQ(getrlimit(RLIMIT_FSIZE, &old), 0);
	small = old;
	small.rlim_cur = FILE_LIMIT;
	signal(SIGXFSZ, SIG_IGN);
	CHECK_EQ(setrlimit(RLIMIT_FSIZE, &small), 0);
	CHECK_EQ(kh_replace(f, "example.com", key_b, 1, false, false,
			    &changed), -EIO);
	CHECK_EQ(setrlimit(RLIMIT_FSIZE, &old), 0);
	signal(SIGXFSZ, SIG_DFL);
	CHECK(!changed);
	CHECK(same_files(f, kept));
}

static void make_key(uint8_t *pub, char *b64)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	struct crypto_sig_key *k;

	CHECK_EQ(crypto_sig_key_generate(&k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k, pub, CRYPTO_SIG_PUB_LEN), 0);
	crypto_sig_key_free(k);
	mem_wipe(priv, sizeof(priv));
	CHECK_EQ(hostkey_base64(pub, b64), 0);
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_knownhosts");

	if (crypto_init()) {
		fprintf(stderr, "cannot set up\n");
		return EXIT_FAILURE;
	}

	make_key(key_a, b64_a);
	make_key(key_b, b64_b);
	make_key(key_c, b64_c);
	RUN(parse_line);
	RUN(name);
	RUN(match_hosts);
	RUN(long_pattern);
	RUN(check_file);
	RUN(plain_name);
	RUN(other_types);
	RUN(long_lines);
	RUN(longest_line);
	RUN(read_cut_short);
	RUN(damaged_lines);
	RUN(not_damaged);
	RUN(unknown_marker);
	RUN(lost_letters);
	RUN(skipped_lines);
	RUN(read_errors);
	RUN(entry);
	RUN(add);
	RUN(bad_names);
	RUN(scan);
	RUN(replace);
	RUN(update_long_lines);
	RUN(replace_says_line);
	RUN(replace_cut_short);
	crypto_exit();

	return test_result();
}
