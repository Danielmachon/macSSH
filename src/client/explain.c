// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/explain.h"
#include "client/hostkey.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

/* The names of the post-quantum method OpenSSH 8.5 to 9.8 has. */
#define SNTRUP_OPENSSH	"sntrup761x25519-sha512@openssh.com"
#define SNTRUP		"sntrup761x25519-sha512"
/* Room for a part of the verdict: a known_hosts place, or ciphers. */
#define VERDICT_PART_MAX	(CONFIG_LINE_MAX + 32)

static const char *const reasons[] = {
	[SSH_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT] =
		"host not allowed to connect",
	[SSH_DISCONNECT_PROTOCOL_ERROR] = "protocol error",
	[SSH_DISCONNECT_KEY_EXCHANGE_FAILED] = "key exchange failed",
	[SSH_DISCONNECT_RESERVED] = "reserved",
	[SSH_DISCONNECT_MAC_ERROR] = "MAC error",
	[SSH_DISCONNECT_COMPRESSION_ERROR] = "compression error",
	[SSH_DISCONNECT_SERVICE_NOT_AVAILABLE] = "service not available",
	[SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED] =
		"protocol version not supported",
	[SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE] =
		"host key not verifiable",
	[SSH_DISCONNECT_CONNECTION_LOST] = "connection lost",
	[SSH_DISCONNECT_BY_APPLICATION] = "by application",
	[SSH_DISCONNECT_TOO_MANY_CONNECTIONS] = "too many connections",
	[SSH_DISCONNECT_AUTH_CANCELLED_BY_USER] = "auth cancelled by user",
	[SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE] =
		"no more auth methods available",
	[SSH_DISCONNECT_ILLEGAL_USER_NAME] = "illegal user name",
};

/* Of CHANNEL_OPEN_FAILURE, RFC 4250 section 4.3. */
static const char *const open_reasons[] = {
	[SSH_OPEN_ADMINISTRATIVELY_PROHIBITED] = "administratively prohibited",
	[SSH_OPEN_CONNECT_FAILED] = "connect failed",
	[SSH_OPEN_UNKNOWN_CHANNEL_TYPE] = "unknown channel type",
	[SSH_OPEN_RESOURCE_SHORTAGE] = "resource shortage",
};

static const char *reason_name(const char *const *names, size_t n,
			       uint32_t code)
{
	if (code >= n || !names[code])
		return "unknown reason";

	return names[code];
}

const char *explain_refused(const struct channel *ch,
			    char buf[EXPLAIN_REFUSED_MAX])
{
	snprintf(buf, EXPLAIN_REFUSED_MAX, "%s (%u)%s%s%s",
		 reason_name(open_reasons, ARRAY_SIZE(open_reasons),
			     ch->open_failure), ch->open_failure,
		 ch->text[0] ? ": \"" : "", ch->text, ch->text[0] ? "\"" : "");

	return buf;
}

static const char *cipher_name(enum crypto_aead_alg alg)
{
	switch (alg) {
	case CRYPTO_AES256_GCM:
		return KEX_AES256_GCM;
	case CRYPTO_CHACHA20_POLY1305:
		return KEX_CHACHA20;
	}

	return "unknown";
}

/* The server's first KEXINIT, if it came and parses. */
static bool server_kexinit(const struct conn *c, struct kex_init *ki)
{
	return c->kexinit.len &&
	       !kex_parse_kexinit(c->kexinit.data, c->kexinit.len, ki);
}

/* Name what the server offers in list @l. */
static void show_list(const struct conn *c, enum kex_list l,
		      const char *what)
{
	struct kex_init ki;
	size_t n;

	if (!server_kexinit(c, &ki))
		return;

	n = ki.list_len[l];
	if (!n) {
		log_err("%s offers no %s", c->name, what);
		return;
	}

	log_err("%s offers %s: %.*s%s", c->name, what,
		(int)(n < EXPLAIN_LIST_MAX ? n : EXPLAIN_LIST_MAX),
		(const char *)ki.list[l], n > EXPLAIN_LIST_MAX ? "..." : "");
}

static bool offers(const struct conn *c, enum kex_list l, const char *name)
{
	struct kex_init ki;

	return server_kexinit(c, &ki) &&
	       name_list_has(ki.list[l], ki.list_len[l], name);
}

/*
 * Say if known_hosts has an ML-DSA key for the host, and where, or that a
 * file without one could not be read whole. No key is all zeros, so any
 * listed one is "changed". A line whose key cannot be read counts if it
 * says that it was one.
 */
static void say_known_pq(const struct conn *c)
{
	uint8_t none[CRYPTO_SIG_PUB_LEN] = { 0 };
	const struct config_files *lists[] = {
		&c->cfg->user_known_hosts, &c->cfg->global_known_hosts,
	};
	const char *unread = NULL;
	struct kh_result r;
	struct kh_place at;

	kh_result_init(&r);

	for (size_t i = 0; i < ARRAY_SIZE(lists); i++) {
		for (size_t j = 0; j < lists[i]->n; j++) {
			const char *path = lists[i]->path[j];

			if (kh_check_file(path, c->name, NULL, none, &r))
				unread = path;
		}
	}

	at = r.status == KH_NEW ? r.damaged_pq : r.at;

	if (at.file)
		log_err("%s has a post-quantum host key in %s:%lu: the server "
			"no longer offers what it did, or someone between is "
			"taking it out", c->name, at.file, at.line);
	else if (unread)
		log_err("%s could not be read to its end, so it is not known "
			"whether %s had a post-quantum host key before", unread,
			c->name);
}

/* What the server's KEXINIT lacks; it is not authenticated. */
static void say_lacks(const struct conn *c, enum kex_refusal why)
{
	switch (why) {
	case KEX_NO_METHOD:
		log_err("%s has no post-quantum key exchange in common: macSSH "
			"needs %s, which OpenSSH has from 9.9", c->name,
			KEX_METHOD);
		show_list(c, KEX_LIST_KEX, "key exchange");

		if (offers(c, KEX_LIST_KEX, SNTRUP_OPENSSH) ||
		    offers(c, KEX_LIST_KEX, SNTRUP))
			log_err("its post-quantum method, %s, is OpenSSH 8.5 "
				"to 9.8's, which macSSH does not take",
				SNTRUP);
		break;
	case KEX_NO_HOST_KEY:
		log_err("%s has no post-quantum host key: macSSH needs %s, "
			"which OpenSSH has from 10.6 "
			"(ssh-keygen -t mldsa44-ed25519 makes one)", c->name,
			KEX_HOST_KEY_ALG);
		show_list(c, KEX_LIST_HOST_KEY, "host keys");
		break;
	case KEX_NO_CIPHER_C2S:
	case KEX_NO_CIPHER_S2C:
		log_err("%s has no cipher in common %s: macSSH takes %s and "
			"%s", c->name, why == KEX_NO_CIPHER_C2S ?
			"to the server" : "from the server", KEX_AES256_GCM,
			KEX_CHACHA20);
		show_list(c, why == KEX_NO_CIPHER_C2S ? KEX_LIST_CIPHER_C2S :
			  KEX_LIST_CIPHER_S2C, "ciphers");
		break;
	case KEX_NO_COMPRESSION:
		log_err("%s does not offer to go without compression",
			c->name);
		show_list(c, KEX_LIST_COMP_S2C, "compression");
		break;
	case KEX_NO_STRICT:
		log_err("%s does not offer strict key exchange, which guards "
			"against the Terrapin attack (CVE-2023-48795); "
			"OpenSSH has it from 9.6", c->name);
		break;
	case KEX_GUESS:
		log_err("%s said a guessed packet of %s follows, but that "
			"exchange has none from the server", c->name,
			KEX_METHOD);
		break;
	default:
		return;
	}

	say_known_pq(c);
}

static bool said_by_kex(const struct conn *c)
{
	switch (c->k.why) {
	case KEX_OK:
		return false;
	case KEX_BAD_HOST_KEY:
		log_err("%s sent a malformed host key", c->name);
		break;
	case KEX_BAD_SIGNATURE:
		log_err("%s: the host key's signature on the key exchange "
			"does not verify: the connection may have been "
			"tampered with", c->name);
		break;
	case KEX_HOST_KEY_REFUSED:
		/* The host key check said why. */
		break;
	case KEX_HOST_KEY_CHANGED:
		log_err("%s: the host key changed within the connection: "
			"someone may be intercepting it", c->name);
		break;
	default:
		say_lacks(c, c->k.why);
		break;
	}

	return true;
}

static void say_disconnect(const struct conn *c)
{
	log_err("%s closed the connection: %s (%u)%s%s%s", c->name,
		reason_name(reasons, ARRAY_SIZE(reasons), c->disconnect_code),
		c->disconnect_code,
		c->disconnect_text[0] ? ": \"" : "", c->disconnect_text,
		c->disconnect_text[0] ? "\"" : "");

	if (!c->disconnect_keyed)
		log_err("(what the server said is not authenticated: it came "
			"before the keys)");
}

/* The system's @err: of a connection, once the server has answered. */
static void say_system(const struct conn *c, int err)
{
	log_err("%s: %s%s", c->name,
		c->v.done ? "the connection was lost: " : "", strerror(-err));
}

void conn_explain(const struct conn *c, int err)
{
	/* conn_open() said why it could not name the host. */
	if (!c->name[0] || said_by_kex(c))
		return;

	if (c->disconnected) {
		say_disconnect(c);
		return;
	}

	if (c->alive_lost) {
		log_err("%s did not answer for %lld s: the connection is taken "
			"as lost (ServerAliveInterval %d, ServerAliveCountMax "
			"%d)", c->name,
			(c->cfg->alive_count_max + 1LL) *
			c->cfg->alive_interval, c->cfg->alive_interval,
			c->cfg->alive_count_max);
		return;
	}

	switch (err) {
	case -ETIMEDOUT:
		/* The kernel gives up on a connection too, in its own time. */
		if (conn_out_of_time(c))
			log_err("%s: no answer within %d s (ConnectTimeout)",
				c->name, c->cfg->connect_timeout);
		else
			say_system(c, err);
		break;
	case -EMLINK:
		log_err("%s: ProxyCommand not run: %s is \"%s\", not a "
			"number below %d: does the configuration lead back to "
			"itself?", c->name, TRANSPORT_DEPTH_ENV,
			getenv(TRANSPORT_DEPTH_ENV), TRANSPORT_DEPTH_MAX);
		break;
	case -EPROTONOSUPPORT:
		log_err("%s does not speak SSH 2.0", c->name);
		break;
	case -EBADMSG:
	case -EMSGSIZE:
		if (!c->v.done)
			log_err("%s did not send a valid SSH identification "
				"line", c->name);
		else if (c->k.err == -EBADMSG)
			log_err("%s sent a malformed key exchange message",
				c->name);
		else
			log_err("%s: a packet was malformed or failed its "
				"integrity check: the connection may have been "
				"tampered with", c->name);
		break;
	case -EPROTO:
		log_err("%s sent a message out of order", c->name);
		break;
	case -ECONNRESET:
		log_err("%s closed the connection%s", c->name,
			c->v.done ? "" : " before identifying itself");
		break;
	case -ENOLINK:
		say_system(c, c->lost);
		break;
	default:
		log_err("%s: %s", c->name, strerror(-err));
		break;
	}
}

void conn_verdict(const struct conn *c)
{
	char fp[HOSTKEY_FP_SIZE], where[VERDICT_PART_MAX];
	const struct kex_algs *a = &c->k.algs;
	char ciphers[VERDICT_PART_MAX];

	if (hostkey_fingerprint(c->host_pub, fp))
		fp[0] = '\0';

	switch (c->key) {
	case CONN_KEY_KNOWN:
		snprintf(where, sizeof(where), "known, %s:%lu", c->kh.at.file,
			 c->kh.at.line);
		break;
	case CONN_KEY_ADDED:
		snprintf(where, sizeof(where), "added to %s",
			 c->cfg->user_known_hosts.path[0]);
		break;
	case CONN_KEY_UNSAVED:
		snprintf(where, sizeof(where), "taken, not saved");
		break;
	default:
		snprintf(where, sizeof(where), "not in known_hosts");
		break;
	}

	if (a->cipher_c2s == a->cipher_s2c)
		snprintf(ciphers, sizeof(ciphers), "%s",
			 cipher_name(a->cipher_c2s));
	else
		snprintf(ciphers, sizeof(ciphers), "%s out, %s in",
			 cipher_name(a->cipher_c2s),
			 cipher_name(a->cipher_s2c));

	log_info("%s: post-quantum: %s, host key %s %s (%s), %s, strict key "
		 "exchange", c->name, KEX_METHOD, KEX_HOST_KEY_ALG, fp, where,
		 ciphers);
}
