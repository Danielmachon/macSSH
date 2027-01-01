/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_KNOWNHOSTS_H
#define MACSSH_CLIENT_KNOWNHOSTS_H

/*
 * known_hosts files as OpenSSH reads them (sshd(8), SSH_KNOWN_HOSTS
 * FILE FORMAT): an optional marker, host patterns, key type, base64
 * key and an optional comment. Only ssh-mldsa44-ed25519 keys are
 * compared; lines with other key types only say that the host is known
 * with them.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "client/hostkey.h"
#include "core/kex.h"
#include "crypto/crypto.h"
#include "util/buf.h"

/*
 * The longest line taken, without its newline: room for 4000 host names
 * of 255 characters, but a file without an end does not fill the memory.
 * A longer one is an error, as no one knows which hosts it names.
 */
#define KH_LINE_MAX	(1024 * 1024)
/* "[" host "]:" port, the name a host is listed under. */
#define KH_HOST_MAX	255
#define KH_PORT_MAX	65535
#define KH_PORT_DIGITS	5
#define KH_NAME_MAX	(1 + KH_HOST_MAX + 2 + KH_PORT_DIGITS)
/* The port a host is listed under by its name alone. */
#define KH_DEFAULT_PORT	22

enum kh_marker {
	KH_PLAIN,
	KH_REVOKED,	/* @revoked: the key is refused */
	KH_CA,		/* @cert-authority: certificates, not taken */
	KH_UNKNOWN,	/* any other, such as a misspelt one, or several */
};

/* One line, pointing into its text. */
struct kh_line {
	enum kh_marker marker;
	const char *hosts, *type, *key;
	size_t hosts_len, type_len, key_len;
	size_t rest_len;	/* from the type to the end of the line */
};

/*
 * Split a line, without its newline: 1 if it holds an entry, 0 if it
 * is blank or a comment, -EBADMSG if it is malformed. Then @l has the
 * fields there are. With a KH_UNKNOWN marker, @hosts is all from the
 * marker up to the key, as each field there may be the hosts'.
 */
int kh_parse_line(const char *s, size_t len, struct kh_line *l);

/* How a host name matches a line's hosts field. */
enum kh_match {
	KH_NO_MATCH,
	KH_PATTERN,	/* by a pattern with * or ? */
	KH_LITERAL,	/* by the name itself, or its hash */
};

/*
 * Match @name, as kh_name() gives it, against @hosts: comma-separated
 * patterns with * and ?, where !pattern excludes, or one hashed name,
 * |1|salt|hash. Case is ignored.
 */
enum kh_match kh_match_hosts(const char *hosts, size_t len,
			     const char *name);

/*
 * The name a host is listed under: @host in lower case for port 22,
 * else "[host]:port". -EINVAL if it does not fit or is empty.
 */
int kh_name(char out[KH_NAME_MAX + 1], const char *host, unsigned int port);

enum kh_status {
	KH_NEW,		/* no ML-DSA key known for the host */
	KH_CHANGED,	/* ML-DSA keys known, but not this one */
	KH_KNOWN,
	KH_REVOKED_KEY,
};

/* Where a line is. @file points to the caller's string. */
struct kh_place {
	const char *file;
	unsigned long line;
};

/*
 * What the files say of a host's key. Every field but status is set
 * only when the status has it.
 */
struct kh_result {
	enum kh_status status;
	/* KNOWN, CHANGED, REVOKED_KEY: the line that decided. */
	struct kh_place at;
	/* KNOWN: listed by its name, not a pattern, so it may be updated. */
	bool literal;
	/* CHANGED: the key that line holds. */
	uint8_t known[CRYPTO_SIG_PUB_LEN];
	/* Any status: the first line with another key type for the host. */
	bool other;
	struct kh_place other_at;
	char other_type[SSH_NAME_MAX + 1];
	/*
	 * Any status: the first line for the host whose key cannot be read,
	 * the first of them that says it was an ML-DSA key, and the first
	 * @revoked one; no @file if none.
	 */
	struct kh_place damaged, damaged_pq, damaged_revoked;
	/* Any status: the first line for the host with a KH_UNKNOWN marker. */
	struct kh_place unknown;
};

void kh_result_init(struct kh_result *r);

/*
 * Look @pub up for @name in @file, adding to @r, so that several files
 * can be looked in: a revoked key outweighs a known one, which
 * outweighs a changed one. An @revoked line for @plain, if that is not
 * NULL, counts as well, and so does one with an unknown marker, which may
 * be meant as one. A missing file is not an error. Returns 0 or an error
 * from reading, -EMSGSIZE for a line longer than KH_LINE_MAX, which has
 * been said.
 */
int kh_check_file(const char *file, const char *name, const char *plain,
		  const uint8_t pub[CRYPTO_SIG_PUB_LEN], struct kh_result *r);

/* A line, newline and NUL: a name or its hash, the type and the key. */
#define KH_ENTRY_MAX	(KH_NAME_MAX + 1 + sizeof(KEX_HOST_KEY_ALG) + \
			 HOSTKEY_BASE64_SIZE + 1)

/*
 * The known_hosts line for @pub under @name, without a newline, with
 * the name hashed under a fresh salt if @hash. -EINVAL unless @name is
 * one kh_name() could have made.
 */
int kh_entry(char out[KH_ENTRY_MAX], const char *name,
	     const uint8_t pub[CRYPTO_SIG_PUB_LEN], bool hash);

/*
 * Append the line for @pub under @name to @file in one write, after a
 * newline if the file does not end in one. A missing file is made with
 * mode 0600. If its directory is missing too and is @make_dir, that is
 * made with mode 0700, as OpenSSH makes ~/.ssh.
 */
int kh_add(const char *file, const char *name,
	   const uint8_t pub[CRYPTO_SIG_PUB_LEN], bool hash,
	   const char *make_dir);

/* Most ML-DSA keys a host key update takes, offered or deprecated. */
#define KH_UPDATE_KEYS_MAX	16

/*
 * What the user's files say of a host whose server offered @keys, for
 * a host key update (draft-ietf-sshm-hostkey-update, as OpenSSH does).
 */
struct kh_scan {
	/* Each offered key: on a line for the host alone. */
	bool listed[KH_UPDATE_KEYS_MAX];
	/* The host's ML-DSA keys that were not offered: to be removed. */
	uint8_t old[KH_UPDATE_KEYS_MAX][CRYPTO_SIG_PUB_LEN];
	size_t n_old;
	/*
	 * Not to be updated: a line for the host by a pattern, with other
	 * names or a marker; an offered key revoked for another name; an
	 * old key under another name; more old keys than are kept.
	 */
	bool complex;
};

/*
 * Scan the @n files for @name and the @n_keys offered keys at @keys,
 * CRYPTO_SIG_PUB_LEN bytes each. A missing file is not an error.
 */
int kh_scan(const char *const *files, size_t n, const char *name,
	    const uint8_t *keys, size_t n_keys, struct kh_scan *s);

/*
 * Rewrite @file with @name's ML-DSA lines for keys not among @keys, as
 * for kh_scan(), removed, and, if @add, a line added for each that has
 * none, hashed if @hash. Only lines for the host alone are touched; the
 * rest, other key types included, stay as they are. As OpenSSH, through
 * a new file renamed over it, the old one kept as @file.old. Sets
 * @changed. -ENOENT if there is no @file, and -ELOOP for a symbolic
 * link, which the new file would take the place of.
 */
int kh_replace(const char *file, const char *name, const uint8_t *keys,
	       size_t n_keys, bool add, bool hash, bool *changed);

#endif
