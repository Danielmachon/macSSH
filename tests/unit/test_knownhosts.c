// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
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
#define T		"ssh-mldsa44-ed25519 "

/* Test files and paths, and how many paths put_file() keeps. */
#define FILE_MAX	16384
#define PATH_SIZE	256
#define PATHS		4
#define DIR_SIZE	64
#define CMD_SIZE	(DIR_SIZE + 16)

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
		NONE("@revoke * t k", -EBADMSG),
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
		char *copy = malloc(strlen(h) + 1);
		enum kh_match m;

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
	size_t n = strlen(first);
	char hosts[sizeof(first) + OPENSSH_PATTERN_MAX];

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
static char b64_a[HOSTKEY_BASE64_SIZE], b64_b[HOSTKEY_BASE64_SIZE];

/* Write @text to the file @name in the test directory; its path. */
static const char *put_file(const char *name, const char *text, size_t len)
{
	static char path[PATHS][PATH_SIZE];
	static unsigned int next;
	char *p = path[next++ % ARRAY_SIZE(path)];
	FILE *f;

	snprintf(p, sizeof(path[0]), "%s/%s", dir, name);
	f = fopen(p, "w");
	CHECK(f);
	if (f) {
		CHECK_EQ(fwrite(text, 1, len, f), len);
		CHECK_EQ(fclose(f), 0);
	}

	return p;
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
	CHECK_EQ(kh_check_file(file, name, pub, &r), 0);

	return r;
}

TEST(check_file)
{
	struct kh_result r;
	const char *f, *fmt;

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

TEST(other_types)
{
	char type[TYPE_TOO_LONG + 1], text[sizeof(type) + sizeof("h  x\n")];
	struct kh_result r;
	const char *f, *fmt;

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

/* Lines that are skipped do not stop the reading or its count. */
TEST(skipped_lines)
{
	static const char start[] = "h " T, nul_start[] = "h\0 " T;
	static char text[2 * KH_LINE_MAX];
	size_t n = 0, len = strlen(start), nul_len = sizeof(nul_start) - 1;
	struct kh_result r;
	const char *f, *fmt;

	fmt = "@foo h " T KA "\nh\nh " T "AAAA\nh " T KA "!\nh " T KA "\r\n"
	      "h " T KB;
	f = put_keys("bad", fmt);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, KA "\r"));
	r = check(f, "h", key_b);
	CHECK_EQ(r.status, KH_KNOWN);
	CHECK_EQ(r.at.line, line_of(fmt, KB));

	/* An overlong line, cut at the limit, then a good one. */
	memset(text, ' ', KH_LINE_MAX);
	memcpy(text, start, len);
	memcpy(text + len, b64_a, strlen(b64_a));
	n = KH_LINE_MAX;
	text[n++] = 'x';
	text[n++] = '\n';
	memcpy(text + n, start, len);
	n += len;
	memcpy(text + n, b64_b, strlen(b64_b));
	n += strlen(b64_b);
	text[n++] = '\n';
	f = put_file("long", text, n);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_CHANGED);
	CHECK_EQ(r.at.line, line_of(text, b64_b));

	/* The longest line taken. */
	f = put_file("longest", text, KH_LINE_MAX);
	r = check(f, "h", key_a);
	CHECK_EQ(r.status, KH_KNOWN);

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
	CHECK_EQ(kh_check_file(dir, "h", key_a, &r), -EIO);
	CHECK_EQ(chmod(f, 0), 0);
	if (geteuid())
		CHECK_EQ(kh_check_file(f, "h", key_a, &r), -EACCES);
}

/* The whole of @path, NUL-terminated, in a static buffer. */
static const char *slurp(const char *path)
{
	static char text[FILE_MAX];
	size_t n = 0;
	FILE *f = fopen(path, "r");

	CHECK(f);
	if (f) {
		n = fread(text, 1, sizeof(text) - 1, f);
		fclose(f);
	}
	text[n] = '\0';

	return text;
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
	static const char *const bad[] = {
		"", "a\nb", "a\n* ssh-ed25519 AAAA\nb", "a b", "a\tb", "*",
		"a?", "!a", "a,b", "[a]b", "[a]", "[a]:", "[]:22", "[a]:0",
		"[a]:022", "[a]:65536", "[a]:123456", "[a]:22x", "[a]:-1",
		"[a:22", "[a]:2]:22", "|1|x", "#a", "@a", "a\\b", "a\x7f",
		"\xc3\xa6", "A", "example.COM", "[A]:2222", "[a]:22",
	};
	char path[PATH_SIZE], line[KH_ENTRY_MAX];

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
	char cmd[CMD_SIZE];

	strcpy(dir, "/tmp/test_knownhosts.XXXXXX");
	if (crypto_init() || !mkdtemp(dir)) {
		fprintf(stderr, "cannot set up\n");
		return EXIT_FAILURE;
	}
	make_key(key_a, b64_a);
	make_key(key_b, b64_b);
	RUN(parse_line);
	RUN(name);
	RUN(match_hosts);
	RUN(long_pattern);
	RUN(check_file);
	RUN(other_types);
	RUN(skipped_lines);
	RUN(read_errors);
	RUN(entry);
	RUN(add);
	RUN(bad_names);
	crypto_exit();
	snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
	CHECK_EQ(system(cmd), 0);

	return test_result();
}
