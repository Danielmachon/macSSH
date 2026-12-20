// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/hostkey.h"
#include "client/knownhosts.h"
#include "core/kex.h"
#include "util/base64.h"
#include "util/log.h"

#define KH_HASH_MAGIC	"|1|"
#define KH_HASH_DELIM	'|'
#define ASCII_DEL	0x7f
/* OpenSSH matches no list with a longer pattern in it (match.c). */
#define KH_PATTERN_MAX	1022

static bool is_blank(char c)
{
	return c == ' ' || c == '\t';
}

static char lower(char c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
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

int kh_parse_line(const char *s, size_t len, struct kh_line *l)
{
	size_t off = 0, n;
	const char *f;

	memset(l, 0, sizeof(*l));
	if (len && s[len - 1] == '\r')
		len--;
	n = field(s, len, &off, &f);
	if (!n || f[0] == '#')
		return 0;
	if (f[0] == '@') {
		if (equals(f, n, "@revoked"))
			l->marker = KH_REVOKED;
		else if (equals(f, n, "@cert-authority"))
			l->marker = KH_CA;
		else
			return -EBADMSG;
		n = field(s, len, &off, &f);
	}
	l->hosts = f;
	l->hosts_len = n;
	l->type_len = field(s, len, &off, &l->type);
	l->key_len = field(s, len, &off, &l->key);
	/* An empty hosts field leaves the others empty too. */
	if (!l->type_len || !l->key_len)
		return -EBADMSG;

	return 1;
}

/* @s matches the pattern @p of @plen bytes, with * and ?, ignoring case. */
static bool glob(const char *p, size_t plen, const char *s)
{
	size_t pi = 0, si = 0, slen = strlen(s), star = 0, mark = 0;
	bool starred = false;

	while (si < slen) {
		if (pi < plen && p[pi] == '*') {
			starred = true;
			star = pi++;
			mark = si;
		} else if (pi < plen &&
			   (p[pi] == '?' || lower(p[pi]) == lower(s[si]))) {
			pi++;
			si++;
		} else if (starred) {
			/* Let the last * take one more character. */
			pi = star + 1;
			si = ++mark;
		} else {
			return false;
		}
	}
	while (pi < plen && p[pi] == '*')
		pi++;

	return pi == plen;
}

/*
 * One hashed name, |1|base64(salt)|base64(HMAC-SHA1(salt, name)), with
 * a salt of 20 bytes, compared as OpenSSH does: as text.
 */
static bool match_hashed(const char *hosts, size_t len, const char *name)
{
	uint8_t salt[CRYPTO_HMAC_SHA1_LEN], mac[CRYPTO_HMAC_SHA1_LEN];
	char hash[BASE64_SIZE(CRYPTO_HMAC_SHA1_LEN)];
	size_t magic = strlen(KH_HASH_MAGIC), salt_len, n;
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
		size_t n = end ? (size_t)(end - hosts) - i : len - i;
		const char *p = hosts + i;
		bool negated = n && p[0] == '!';

		if (negated) {
			p++;
			n--;
		}
		if (n > KH_PATTERN_MAX)
			return KH_NO_MATCH;
		if (glob(p, n, name)) {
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
		*p++ = lower(host[i]);
	if (port != KH_DEFAULT_PORT)
		p += sprintf(p, "]:%u", port);
	*p = '\0';

	return 0;
}

void kh_result_init(struct kh_result *r)
{
	memset(r, 0, sizeof(*r));
	r->status = KH_NEW;
}

/*
 * The next line of @f into @buf, without its newline: 1, or 0 at the
 * end. *@skip is set if it was longer than @size and cut.
 */
static int read_line(FILE *f, char *buf, size_t size, size_t *len,
		     bool *skip)
{
	bool any = false;
	size_t n = 0;
	int c;

	*skip = false;
	while ((c = getc(f)) != EOF) {
		any = true;
		if (c == '\n')
			break;
		if (n < size)
			buf[n++] = c;
		else
			*skip = true;
	}
	if (ferror(f))
		return -EIO;
	*len = n;

	return any;
}

static void check_line(const struct kh_line *l, enum kh_match m,
		       const struct kh_place *at,
		       const uint8_t pub[CRYPTO_SIG_PUB_LEN],
		       struct kh_result *r)
{
	uint8_t key[CRYPTO_SIG_PUB_LEN];
	bool same;

	if (!equals(l->type, l->type_len, KEX_HOST_KEY_ALG)) {
		if (l->marker == KH_PLAIN && !r->other) {
			size_t n = l->type_len;

			if (n > SSH_NAME_MAX)
				n = SSH_NAME_MAX;
			memcpy(r->other_type, l->type, n);
			r->other_type[n] = '\0';
			r->other_at = *at;
			r->other = true;
		}
		return;
	}
	if (hostkey_from_base64(l->key, l->key_len, key)) {
		log_debug("%s:%lu: not a valid %s key, skipped", at->file,
			  at->line, KEX_HOST_KEY_ALG);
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

int kh_check_file(const char *file, const char *name,
		  const uint8_t pub[CRYPTO_SIG_PUB_LEN], struct kh_result *r)
{
	struct kh_place at = { .file = file };
	struct kh_line l;
	size_t len;
	bool skip;
	char *buf;
	FILE *f;
	int ret;

	f = fopen(file, "re");
	if (!f)
		return errno == ENOENT ? 0 : -errno;
	buf = malloc(KH_LINE_MAX);
	if (!buf) {
		fclose(f);
		return -ENOMEM;
	}
	while ((ret = read_line(f, buf, KH_LINE_MAX, &len, &skip)) > 0) {
		enum kh_match m;

		at.line++;
		if (skip) {
			log_debug("%s:%lu: line too long, skipped", file,
				  at.line);
			continue;
		}
		ret = kh_parse_line(buf, len, &l);
		if (ret < 0)
			log_debug("%s:%lu: malformed, skipped", file, at.line);
		if (ret <= 0 || l.marker == KH_CA)
			continue;
		m = kh_match_hosts(l.hosts, l.hosts_len, name);
		if (m)
			check_line(&l, m, &at, pub, r);
	}
	fclose(f);
	free(buf);

	return ret;
}
