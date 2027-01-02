// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * known_hosts lines and host patterns. The first byte picks a mode:
 *
 *   0  a line, parsed and its hosts field matched against names
 *   1  a host name and port, written as an entry, plain or hashed,
 *      which must parse back as one line that names it and its key
 *   2  a whole file, looked in for a name
 *   3  a hosts field and a name, split at the first NUL
 *
 * Nothing may crash or leak, and what a parse returns must lie in its
 * input.
 */

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "client/hostkey.h"
#include "client/knownhosts.h"
#include "crypto/crypto.h"
#include "util/mem.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static const char *const names[] = {
	"example.org", "[example.org]:2222", "a", "10.0.0.1", "[::1]:22",
};

static uint8_t pub[CRYPTO_SIG_PUB_LEN];
static int file_fd = -1;
static char file_path[64];

static void setup(void)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	struct crypto_sig_key *k;

	assert(crypto_init() == 0);
	assert(crypto_sig_key_generate(&k, priv, sizeof(priv)) == 0);
	assert(crypto_sig_key_public(k, pub, sizeof(pub)) == 0);
	crypto_sig_key_free(k);
	file_fd = memfd_create("known_hosts", 0);
	assert(file_fd >= 0);
	snprintf(file_path, sizeof(file_path), "/proc/self/fd/%d", file_fd);
}

static void inside(const char *p, size_t n, const char *s, size_t len)
{
	assert(!n || (p >= s && p + n <= s + len));
}

static void one_line(const char *s, size_t len)
{
	struct kh_line l;
	int ret;

	ret = kh_parse_line(s, len, &l);
	assert(ret == 0 || ret == 1 || ret == -EBADMSG);

	inside(l.hosts, l.hosts_len, s, len);
	inside(l.type, l.type_len, s, len);
	inside(l.type, l.rest_len, s, len);
	inside(l.key, l.key_len, s, len);

	if (ret != 1)
		return;

	assert(l.hosts_len && l.type_len && l.key_len);

	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		enum kh_match m = kh_match_hosts(l.hosts, l.hosts_len,
						 names[i]);

		assert(m == KH_NO_MATCH || m == KH_PATTERN ||
		       m == KH_LITERAL);
	}
}

/* An entry for any name kh_name() takes names it, and nothing else. */
static void entry(const uint8_t *data, size_t size)
{
	char host[KH_HOST_MAX + 2], name[KH_NAME_MAX + 1];
	uint8_t key[CRYPTO_SIG_PUB_LEN];
	char line[KH_ENTRY_MAX];
	unsigned int port;
	struct kh_line l;
	bool hash;
	size_t n;

	if (size < 3)
		return;

	port = data[0] << 8 | data[1];
	hash = data[2] & 1;
	data += 3;
	size -= 3;
	n = size < sizeof(host) - 1 ? size : sizeof(host) - 1;
	memcpy(host, data, n);
	host[n] = '\0';

	if (kh_name(name, host, port))
		return;

	if (kh_entry(line, name, pub, hash))
		return;

	assert(!strchr(line, '\n') && !strchr(line, '\r'));
	assert(kh_parse_line(line, strlen(line), &l) == 1);
	assert(l.marker == KH_PLAIN);
	assert(l.type_len == strlen(KEX_HOST_KEY_ALG) &&
	       !memcmp(l.type, KEX_HOST_KEY_ALG, l.type_len));
	assert(kh_match_hosts(l.hosts, l.hosts_len, name) == KH_LITERAL);

	if (!hash)
		assert(l.hosts_len == strlen(name) &&
		       !memcmp(l.hosts, name, l.hosts_len));

	assert(hostkey_from_base64(l.key, l.key_len, key) == 0);
	assert(!memcmp(key, pub, sizeof(key)));

	/* Nothing after the key. */
	assert(l.key + l.key_len == line + strlen(line));
}

static void whole_file(const uint8_t *data, size_t size)
{
	struct kh_result r;
	int err;

	assert(ftruncate(file_fd, 0) == 0);
	assert(pwrite(file_fd, data, size, 0) == (ssize_t)size);

	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		kh_result_init(&r);
		err = kh_check_file(file_path, names[i], names[0], pub, &r);
		assert(err == 0 || (err == -EMSGSIZE && size > KH_LINE_MAX));
		assert(r.status == KH_NEW || r.status == KH_CHANGED ||
		       r.status == KH_KNOWN || r.status == KH_REVOKED_KEY);

		if (r.status != KH_NEW)
			assert(r.at.file == file_path && r.at.line);

		if (r.other)
			assert(strlen(r.other_type) <= SSH_NAME_MAX);

		assert(!r.damaged.file == !r.damaged.line);
		assert(!r.damaged_pq.file || r.damaged.file);
		assert(!r.damaged_revoked.file == !r.damaged_revoked.line);
		assert(!r.unknown.file == !r.unknown.line);
	}
}

static void pattern(const char *s, size_t len)
{
	const char *nul = memchr(s, '\0', len);
	char name[KH_NAME_MAX + 1];
	enum kh_match r;
	size_t n;
	size_t m;

	n = nul ? (size_t)(nul - s) : len;
	m = nul ? len - n - 1 : 0;
	if (m > KH_NAME_MAX)
		m = KH_NAME_MAX;

	memcpy(name, nul ? nul + 1 : "", m);
	name[m] = '\0';
	r = kh_match_hosts(s, n, name);
	assert(r == KH_NO_MATCH || r == KH_PATTERN || r == KH_LITERAL);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *copy;

	if (file_fd < 0)
		setup();

	if (!size)
		return 0;

	/* A copy of the exact size, so that ASan sees any overread. */
	copy = malloc(size - 1 ? size - 1 : 1);
	assert(copy);
	memcpy(copy, data + 1, size - 1);

	switch (data[0] % 4) {
	case 0:
		one_line(copy, size - 1);
		break;
	case 1:
		entry((const uint8_t *)copy, size - 1);
		break;
	case 2:
		whole_file((const uint8_t *)copy, size - 1);
		break;
	case 3:
		pattern(copy, size - 1);
		break;
	}

	free(copy);

	return 0;
}
