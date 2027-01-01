// SPDX-License-Identifier: GPL-3.0-or-later

#define _GNU_SOURCE	/* memmem() */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/hostkey.h"
#include "client/knownhosts.h"
#include "core/kex.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/log.h"
#include "util/match.h"
#include "util/mem.h"

#define KH_HASH_MAGIC	"|1|"
#define KH_HASH_DELIM	'|'
#define ASCII_DEL	0x7f
#define DECIMAL		10
#define KH_PORT_SEP	"]:"
/* For the longest line and its newline. */
#define LINE_ROOM	(KH_LINE_MAX + 1)
#define KH_FILE_MODE	0600
#define KH_DIR_MODE	0700
/* OpenSSH matches no list with a longer pattern in it (match.c). */
#define KH_PATTERN_MAX	1022
/* A rewrite goes through file.XXXXXX, and keeps file.old, as OpenSSH. */
#define KH_TEMP_SUFFIX	".XXXXXX"
#define KH_OLD_SUFFIX	".old"
#define KH_MODE_BITS	0777
/* How the base64 of each KEX_HOST_KEY_ALG key begins: with that name. */
#define KH_KEY_START	"AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MT"
/* And that of any key: with the length of its type's name. */
#define KH_ANY_KEY_START	"AAAA"

static bool is_blank(char c)
{
	return c == ' ' || c == '\t';
}

static bool equals(const char *s, size_t len, const char *word)
{
	return len == strlen(word) && !memcmp(s, word, len);
}

/* The next blank-separated field at *@off, and its length. */
static size_t field(const char *s, size_t len, size_t *off, const char **f)
{
	size_t start;

	while (*off < len && is_blank(s[*off]))
		(*off)++;

	start = *off;

	while (*off < len && !is_blank(s[*off]))
		(*off)++;

	*f = s + start;

	return *off - start;
}

static enum kh_marker marker(const char *f, size_t n)
{
	if (equals(f, n, "@revoked"))
		return KH_REVOKED;

	if (equals(f, n, "@cert-authority"))
		return KH_CA;

	return KH_UNKNOWN;
}

/*
 * Where the fields from @off end that may name hosts, if the marker before
 * them may go on in the next ones: with the one before the type of a key,
 * or with the last one if no key is seen.
 */
static size_t names_end(const char *s, size_t len, size_t off)
{
	size_t next, type_len, key_len;
	const char *name, *type, *key;

	do {
		field(s, len, &off, &name);
		next = off;
		type_len = field(s, len, &next, &type);
		key_len = field(s, len, &next, &key);
	} while (type_len && !equals(type, type_len, KEX_HOST_KEY_ALG) &&
		 (key_len < strlen(KH_ANY_KEY_START) ||
		  memcmp(key, KH_ANY_KEY_START, strlen(KH_ANY_KEY_START))));

	return off;
}

int kh_parse_line(const char *s, size_t len, struct kh_line *l)
{
	size_t off = 0, n, end;
	const char *f, *first;

	memset(l, 0, sizeof(*l));

	if (len && s[len - 1] == '\r')
		len--;

	n = field(s, len, &off, &f);
	if (!n || f[0] == '#')
		return 0;

	if (f[0] == '@') {
		first = f;
		l->marker = marker(f, n);
		end = names_end(s, len, off);
		n = field(s, len, &off, &f);

		/* A second marker, or, if the key follows, the hosts. */
		if (n && f[0] == '@' && off != end)
			l->marker = KH_UNKNOWN;

		if (l->marker == KH_UNKNOWN) {
			f = first;
			n = s + end - f;
			off = end;
		}
	}

	l->hosts = f;
	l->hosts_len = n;
	l->type_len = field(s, len, &off, &l->type);
	l->rest_len = s + len - l->type;
	l->key_len = field(s, len, &off, &l->key);

	/* An empty hosts field leaves the others empty too. */
	if (!l->type_len || !l->key_len)
		return -EBADMSG;

	return 1;
}

/*
 * One hashed name, |1|base64(salt)|base64(HMAC-SHA1(salt, name)), with
 * a salt of 20 bytes, compared as OpenSSH does: as text.
 */
static bool match_hashed(const char *hosts, size_t len, const char *name)
{
	uint8_t salt[CRYPTO_HMAC_SHA1_LEN], mac[CRYPTO_HMAC_SHA1_LEN];
	size_t magic = strlen(KH_HASH_MAGIC), salt_len, n;
	char hash[BASE64_SIZE(CRYPTO_HMAC_SHA1_LEN)];
	const char *s, *bar;

	if (len < magic || memcmp(hosts, KH_HASH_MAGIC, magic))
		return false;

	s = hosts + magic;
	len -= magic;
	bar = memchr(s, KH_HASH_DELIM, len);
	if (!bar)
		return false;

	salt_len = bar - s;
	if (base64_decode(salt, sizeof(salt), &n, s, salt_len) ||
	    n != sizeof(salt))
		return false;

	if (crypto_hmac_sha1(salt, sizeof(salt), name, strlen(name), mac) ||
	    base64_encode(hash, sizeof(hash), mac, sizeof(mac), true))
		return false;

	return equals(bar + 1, len - salt_len - 1, hash);
}

enum kh_match kh_match_hosts(const char *hosts, size_t len,
			     const char *name)
{
	enum kh_match best = KH_NO_MATCH;
	size_t i = 0;

	if (len && hosts[0] == KH_HASH_DELIM)
		return match_hashed(hosts, len, name) ? KH_LITERAL :
							KH_NO_MATCH;

	while (i <= len) {
		const char *end = memchr(hosts + i, ',', len - i);
		const char *p = hosts + i;
		bool negated;
		size_t n;

		n = end ? (size_t)(end - hosts) - i : len - i;
		negated = n && p[0] == '!';
		if (negated) {
			p++;
			n--;
		}

		if (n > KH_PATTERN_MAX)
			return KH_NO_MATCH;

		if (match_pattern(p, n, name, true)) {
			if (negated)
				return KH_NO_MATCH;

			if (memchr(p, '*', n) || memchr(p, '?', n))
				best = best ? best : KH_PATTERN;
			else
				best = KH_LITERAL;
		}

		if (!end)
			break;

		i = end - hosts + 1;
	}

	return best;
}

/* Characters a host name may have here: none that the file treats apart. */
static bool name_char(char c)
{
	return c > ' ' && c < ASCII_DEL && !strchr(",*?![]|#@\\", c);
}

/* @n bytes at @s of a host name in lower case, at most 255. */
static bool valid_host(const char *s, size_t n)
{
	if (!n || n > KH_HOST_MAX)
		return false;

	for (size_t i = 0; i < n; i++) {
		if (!name_char(s[i]) || s[i] != match_lower(s[i]))
			return false;
	}

	return true;
}

/* A name as kh_name() makes it: host, or [host]:port. */
static bool valid_name(const char *name)
{
	const char *end;
	long port;

	if (name[0] != '[')
		return valid_host(name, strlen(name));

	end = strstr(name, KH_PORT_SEP);
	if (!end || !valid_host(name + 1, end - name - 1))
		return false;

	end += strlen(KH_PORT_SEP);

	/* Digits as %u writes them, from 1 to the most, but not the default. */
	if (end[0] < '1' || end[0] > '9' || strlen(end) > KH_PORT_DIGITS ||
	    strspn(end, "0123456789") != strlen(end))
		return false;

	port = strtol(end, NULL, DECIMAL);

	return port <= KH_PORT_MAX && port != KH_DEFAULT_PORT;
}

int kh_name(char out[KH_NAME_MAX + 1], const char *host, unsigned int port)
{
	size_t len = strlen(host);
	char *p = out;

	if (!len || len > KH_HOST_MAX || port < 1 || port > KH_PORT_MAX)
		return -EINVAL;

	for (size_t i = 0; i < len; i++) {
		if (!name_char(host[i]))
			return -EINVAL;
	}

	if (port != KH_DEFAULT_PORT)
		*p++ = '[';

	for (size_t i = 0; i < len; i++)
		*p++ = match_lower(host[i]);

	if (port != KH_DEFAULT_PORT)
		p += sprintf(p, "]:%u", port);

	*p = '\0';

	return 0;
}

/* With a marker that is not known, each field up to the key may name it. */
static enum kh_match match_line(const struct kh_line *l, const char *name)
{
	enum kh_match m = KH_NO_MATCH;
	size_t off = 0, n;
	const char *f;

	if (l->marker != KH_UNKNOWN)
		return kh_match_hosts(l->hosts, l->hosts_len, name);

	while (!m && (n = field(l->hosts, l->hosts_len, &off, &f)))
		m = kh_match_hosts(f, n, name);

	return m;
}

void kh_result_init(struct kh_result *r)
{
	memset(r, 0, sizeof(*r));
	r->status = KH_NEW;
}

/*
 * The next line of @f into @b, and its length without the newline: 1, or
 * 0 at the end. @at is where that is, before and after.
 */
static int read_line(FILE *f, struct kh_place *at, struct buf *b, size_t *len)
{
	int c, err = 0;

	buf_reset(b);
	at->line++;

	do {
		c = getc(f);
		if (c != EOF)
			err = buf_put_u8(b, c);
	} while (!err && c != EOF && c != '\n');

	if (!err && ferror(f))
		err = -EIO;

	*len = b->len - (!err && c == '\n');

	if (!err && *len > KH_LINE_MAX)
		err = -EMSGSIZE;

	if (err == -EMSGSIZE)
		log_err("%s:%lu: the line is longer than %d bytes", at->file,
			at->line, KH_LINE_MAX);

	return err ? err : b->len > 0;
}

/* Whether a line says by its type, or the start of a key, that it is ours. */
static bool says_ours(const struct kh_line *l)
{
	return equals(l->type, l->type_len, KEX_HOST_KEY_ALG) ||
	       memmem(l->type, l->rest_len, KH_KEY_START,
		      strlen(KH_KEY_START));
}

/* Whether a line ends before one can tell that it is not. */
static bool ends_early(const struct kh_line *l)
{
	return !l->key_len && l->type_len < strlen(KEX_HOST_KEY_ALG) &&
	       !memcmp(l->type, KEX_HOST_KEY_ALG, l->type_len);
}

static void note(struct kh_place *first, const struct kh_place *at)
{
	if (!first->file)
		*first = *at;
}

static void check_line(const struct kh_line *l, enum kh_match m,
		       const struct kh_place *at,
		       const uint8_t pub[CRYPTO_SIG_PUB_LEN],
		       struct kh_result *r)
{
	uint8_t key[CRYPTO_SIG_PUB_LEN];
	bool ours = says_ours(l), same;

	/* Whatever its key: no one knows what the line says of it. */
	if (l->marker == KH_UNKNOWN) {
		note(&r->unknown, at);
		return;
	}

	if (!ours && !ends_early(l)) {
		size_t n = l->type_len;

		if (n > SSH_NAME_MAX)
			n = SSH_NAME_MAX;

		if (l->marker == KH_REVOKED) {
			log_debug("%s:%lu: revokes only a %.*s key", at->file,
				  at->line, (int)n, l->type);
		} else if (!r->other) {
			memcpy(r->other_type, l->type, n);
			r->other_type[n] = '\0';
			r->other_at = *at;
			r->other = true;
		}

		return;
	}

	if (!equals(l->type, l->type_len, KEX_HOST_KEY_ALG) ||
	    hostkey_from_base64(l->key, l->key_len, key)) {
		log_debug("%s:%lu: not a valid %s key", at->file, at->line,
			  KEX_HOST_KEY_ALG);

		if (l->marker == KH_REVOKED) {
			note(&r->damaged_revoked, at);
			return;
		}

		note(&r->damaged, at);

		if (ours)
			note(&r->damaged_pq, at);

		return;
	}

	same = crypto_memeq(key, pub, sizeof(key));

	if (l->marker == KH_REVOKED) {
		if (same && r->status != KH_REVOKED_KEY) {
			r->status = KH_REVOKED_KEY;
			r->at = *at;
		}
	} else if (same && r->status < KH_KNOWN) {
		r->status = KH_KNOWN;
		r->at = *at;
		r->literal = m == KH_LITERAL;
	} else if (!same && r->status < KH_CHANGED) {
		r->status = KH_CHANGED;
		r->at = *at;
		memcpy(r->known, key, sizeof(key));
	}
}

int kh_check_file(const char *file, const char *name, const char *plain,
		  const uint8_t pub[CRYPTO_SIG_PUB_LEN], struct kh_result *r)
{
	struct kh_place at = { .file = file };
	struct kh_line l;
	struct buf b;
	size_t len;
	FILE *f;
	int ret;

	f = fopen(file, "re");
	if (!f)
		return errno == ENOENT ? 0 : -errno;

	buf_init(&b, LINE_ROOM);

	while ((ret = read_line(f, &at, &b, &len)) > 0) {
		enum kh_match m;

		ret = kh_parse_line((const char *)b.data, len, &l);
		if (l.marker == KH_UNKNOWN)
			log_debug("%s:%lu: the marker is not known", file,
				  at.line);
		else if (ret < 0)
			log_debug("%s:%lu: malformed", file, at.line);

		/* No hosts: a blank line, a comment or a marker alone. */
		if (!l.hosts_len || l.marker == KH_CA)
			continue;

		m = match_line(&l, name);
		if (!m && plain && l.marker != KH_PLAIN)
			m = match_line(&l, plain);

		if (m)
			check_line(&l, m, &at, pub, r);
	}

	fclose(f);
	buf_free(&b);

	return ret;
}

int kh_entry(char out[KH_ENTRY_MAX], const char *name,
	     const uint8_t pub[CRYPTO_SIG_PUB_LEN], bool hash)
{
	uint8_t salt[CRYPTO_HMAC_SHA1_LEN], mac[CRYPTO_HMAC_SHA1_LEN];
	char salt64[BASE64_SIZE(CRYPTO_HMAC_SHA1_LEN)];
	char mac64[BASE64_SIZE(CRYPTO_HMAC_SHA1_LEN)];
	char key[HOSTKEY_BASE64_SIZE];
	int err, n;

	/* Nothing the file treats apart, so one line holds one entry. */
	if (!valid_name(name))
		return -EINVAL;

	err = hostkey_base64(pub, key);
	if (err)
		return err;

	if (!hash) {
		n = snprintf(out, KH_ENTRY_MAX, "%s %s %s", name,
			     KEX_HOST_KEY_ALG, key);
		return n > 0 && (size_t)n < KH_ENTRY_MAX ? 0 : -EINVAL;
	}

	err = crypto_random(salt, sizeof(salt));
	if (!err)
		err = crypto_hmac_sha1(salt, sizeof(salt), name, strlen(name),
				       mac);

	if (!err)
		err = base64_encode(salt64, sizeof(salt64), salt, sizeof(salt),
				    true);

	if (!err)
		err = base64_encode(mac64, sizeof(mac64), mac, sizeof(mac),
				    true);

	if (err)
		return err;

	n = snprintf(out, KH_ENTRY_MAX, "%s%s|%s %s %s", KH_HASH_MAGIC,
		     salt64, mac64, KEX_HOST_KEY_ALG, key);

	return n > 0 && (size_t)n < KH_ENTRY_MAX ? 0 : -EINVAL;
}

static int write_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0)
			return -errno;

		p += w;
		n -= w;
	}

	return 0;
}

/* Whether @file's directory is @dir. */
static bool in_dir(const char *file, const char *dir)
{
	const char *slash = strrchr(file, '/');
	size_t n = strlen(dir);

	return slash && (size_t)(slash - file) == n && !memcmp(file, dir, n);
}

static int open_append(const char *file, const char *make_dir)
{
	int flags = O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC;
	int fd = open(file, flags, KH_FILE_MODE);

	if (fd < 0 && errno == ENOENT && make_dir && in_dir(file, make_dir)) {
		if (mkdir(make_dir, KH_DIR_MODE) && errno != EEXIST)
			return -errno;

		fd = open(file, flags, KH_FILE_MODE);
	}

	return fd < 0 ? -errno : fd;
}

int kh_add(const char *file, const char *name,
	   const uint8_t pub[CRYPTO_SIG_PUB_LEN], bool hash,
	   const char *make_dir)
{
	/* A newline first, if the file needs one, and after. */
	char line[1 + KH_ENTRY_MAX + 1] = "\n";
	const char *start = line + 1;
	struct stat st;
	int err, fd;
	char last;

	err = kh_entry(line + 1, name, pub, hash);
	if (err)
		return err;

	strcat(line, "\n");
	fd = open_append(file, make_dir);
	if (fd < 0)
		return fd;

	err = fstat(fd, &st) ? -errno : 0;
	if (!err && st.st_size > 0) {
		ssize_t n = pread(fd, &last, 1, st.st_size - 1);

		if (n < 0)
			err = -errno;
		else if (n == 1 && last != '\n')
			start = line;
	}

	if (!err)
		err = write_all(fd, start, strlen(start));

	if (close(fd) && !err)
		err = -errno;

	return err;
}

/* A line that lists the host by one name or hash, with no marker. */
static bool alone(const struct kh_line *l)
{
	return l->marker == KH_PLAIN && !memchr(l->hosts, ',', l->hosts_len);
}

/* Whether @l holds an ML-DSA key, which is then in @pub. */
static bool mldsa_key(const struct kh_line *l, uint8_t pub[CRYPTO_SIG_PUB_LEN])
{
	return equals(l->type, l->type_len, KEX_HOST_KEY_ALG) &&
	       !hostkey_from_base64(l->key, l->key_len, pub);
}

/* Where @pub is among the @n @keys, or -1. */
static int key_index(const uint8_t *keys, size_t n,
		     const uint8_t pub[CRYPTO_SIG_PUB_LEN])
{
	for (size_t i = 0; i < n; i++) {
		if (!memcmp(keys + i * CRYPTO_SIG_PUB_LEN, pub,
			    CRYPTO_SIG_PUB_LEN))
			return i;
	}

	return -1;
}

struct scan_arg {
	const char *name;
	const uint8_t *keys;
	size_t n_keys;
	struct kh_scan *s;
	bool second;
};

/* The first pass takes the host's lines, the second looks for its old keys. */
static void scan_line(const struct kh_line *l, struct scan_arg *a)
{
	enum kh_match m = match_line(l, a->name);
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	struct kh_scan *s = a->s;
	bool ml;
	int i;

	ml = mldsa_key(l, pub);

	if (a->second) {
		if (!m && ml && key_index(s->old[0], s->n_old, pub) >= 0)
			s->complex = true;

		return;
	}

	/* A key that these files have as revoked, or may, is not learnt. */
	if (!m) {
		if (l->marker != KH_PLAIN && l->marker != KH_CA && ml &&
		    key_index(a->keys, a->n_keys, pub) >= 0)
			s->complex = true;

		return;
	}

	if (m == KH_PATTERN || !alone(l)) {
		s->complex = true;
		return;
	}

	if (!ml)
		return;

	i = key_index(a->keys, a->n_keys, pub);
	if (i >= 0) {
		s->listed[i] = true;
		return;
	}

	if (key_index(s->old[0], s->n_old, pub) >= 0)
		return;

	if (s->n_old < ARRAY_SIZE(s->old))
		memcpy(s->old[s->n_old++], pub, CRYPTO_SIG_PUB_LEN);
	else
		s->complex = true;
}

static int scan_file(const char *file, struct scan_arg *a)
{
	struct kh_place at = { .file = file };
	struct kh_line l;
	struct buf b;
	size_t len;
	FILE *f;
	int ret;

	f = fopen(file, "re");
	if (!f)
		return errno == ENOENT ? 0 : -errno;

	buf_init(&b, LINE_ROOM);

	while ((ret = read_line(f, &at, &b, &len)) > 0) {
		if (kh_parse_line((const char *)b.data, len, &l) > 0)
			scan_line(&l, a);
	}

	fclose(f);
	buf_free(&b);

	return ret;
}

int kh_scan(const char *const *files, size_t n, const char *name,
	    const uint8_t *keys, size_t n_keys, struct kh_scan *s)
{
	struct scan_arg a = {
		.name = name, .keys = keys, .n_keys = n_keys, .s = s,
	};
	int err = 0;

	memset(s, 0, sizeof(*s));

	if (n_keys > ARRAY_SIZE(s->listed))
		return -E2BIG;

	for (size_t i = 0; i < n && !err; i++)
		err = scan_file(files[i], &a);

	/* Then the old keys, now known, under other names. */
	a.second = true;

	for (size_t i = 0; i < n && !err; i++)
		err = scan_file(files[i], &a);

	return err;
}

/*
 * Whether the line of @len bytes at @s goes: one of @name's alone, with
 * an ML-DSA key not among @keys. Kept ones among them are marked.
 */
static bool drops(const char *s, size_t len, const char *name,
		  const uint8_t *keys, size_t n_keys, bool *present,
		  uint8_t pub[CRYPTO_SIG_PUB_LEN])
{
	struct kh_line l;
	int i;

	if (kh_parse_line(s, len, &l) <= 0 || !alone(&l) ||
	    kh_match_hosts(l.hosts, l.hosts_len, name) != KH_LITERAL ||
	    !mldsa_key(&l, pub))
		return false;

	i = key_index(keys, n_keys, pub);
	if (i >= 0)
		present[i] = true;

	return i < 0;
}

/* @n bytes at @s to @f, and a newline. */
static int put_line(FILE *f, const char *s, size_t n)
{
	if (fwrite(s, 1, n, f) != n || putc('\n', f) == EOF)
		return -EIO;

	return 0;
}

/* Copy @in to @out, as kh_replace() says. */
static int copy_replacing(FILE *in, FILE *out, const char *file,
			  const char *name, const uint8_t *keys, size_t n_keys,
			  bool add, bool hash, bool *changed)
{
	char fp[HOSTKEY_FP_SIZE], entry[KH_ENTRY_MAX];
	bool present[KH_UPDATE_KEYS_MAX] = { false };
	struct kh_place at = { .file = file };
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	struct buf b;
	size_t len;
	int err;

	buf_init(&b, LINE_ROOM);

	while ((err = read_line(in, &at, &b, &len)) > 0) {
		const char *line = (const char *)b.data;

		if (!drops(line, len, name, keys, n_keys, present, pub)) {
			err = put_line(out, line, len);
			if (err)
				break;

			continue;
		}

		*changed = true;

		if (!hostkey_fingerprint(pub, fp))
			log_info("%s:%lu: removed %s, which %s no longer has",
				 file, at.line, fp, name);
	}

	buf_free(&b);

	for (size_t i = 0; add && i < n_keys && !err; i++) {
		const uint8_t *key = keys + i * CRYPTO_SIG_PUB_LEN;

		if (present[i])
			continue;

		err = kh_entry(entry, name, key, hash);
		if (!err)
			err = put_line(out, entry, strlen(entry));

		*changed = true;

		if (!err && !hostkey_fingerprint(key, fp))
			log_info("%s: added %s, which %s proved it has", file,
				 fp, name);
	}

	return err;
}

/* @file with @suffix, in a new string. */
static char *with_suffix(const char *file, const char *suffix)
{
	char *s = malloc(strlen(file) + strlen(suffix) + 1);

	if (s)
		strcat(strcpy(s, file), suffix);

	return s;
}

/* @file.old as a link to @file, then @temp renamed over @file. */
static int swap_in(const char *file, const char *temp)
{
	char *old = with_suffix(file, KH_OLD_SUFFIX);
	int err = 0;

	if (!old)
		return -ENOMEM;

	if (unlink(old) && errno != ENOENT)
		err = -errno;

	if (!err && link(file, old))
		err = -errno;

	if (!err && rename(temp, file))
		err = -errno;

	free(old);

	return err;
}

/* Open @file for reading, but not through a symbolic link: -ELOOP. */
static int open_no_link(const char *file, FILE **f)
{
	int err, fd;

	fd = open(file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;

	*f = fdopen(fd, "r");
	if (*f)
		return 0;

	err = -errno;
	close(fd);

	return err;
}

int kh_replace(const char *file, const char *name, const uint8_t *keys,
	       size_t n_keys, bool add, bool hash, bool *changed)
{
	FILE *in, *out = NULL;
	char *temp = NULL;
	int err = 0, fd;
	struct stat st;

	*changed = false;

	if (n_keys > KH_UPDATE_KEYS_MAX)
		return -E2BIG;

	err = open_no_link(file, &in);
	if (err)
		return err;

	if (fstat(fileno(in), &st))
		err = -errno;

	if (!err)
		temp = with_suffix(file, KH_TEMP_SUFFIX);

	if (!err && !temp)
		err = -ENOMEM;

	fd = err ? -1 : mkstemp(temp);
	if (!err && fd < 0)
		err = -errno;

	if (!err && fchmod(fd, st.st_mode & KH_MODE_BITS))
		err = -errno;

	if (!err) {
		out = fdopen(fd, "w");
		if (!out)
			err = -errno;
	}

	if (!err)
		err = copy_replacing(in, out, file, name, keys, n_keys, add,
				     hash, changed);

	if (!err && fflush(out))
		err = -errno;

	if (!err && fsync(fileno(out)))
		err = -errno;

	if (out) {
		if (fclose(out) && !err)
			err = -errno;
	} else if (fd >= 0) {
		close(fd);
	}

	fclose(in);

	if (!err && *changed)
		err = swap_in(file, temp);

	if (temp && (err || !*changed))
		unlink(temp);

	free(temp);

	if (err)
		*changed = false;

	return err;
}
