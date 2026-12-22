// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The host key update fed the server's list and its reply to a prove
 * request: the first byte is how much of the rest is the list, after
 * hostkeys-00's name and want_reply; what follows is the reply, after
 * REQUEST_SUCCESS. known_hosts, a file of our own, lists one key for
 * the host first. Nothing may crash or leak.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "client/config.h"
#include "client/conn.h"
#include "client/hostkeys.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

#define HOST	"example.com"
#define DIR	"/tmp/fuzz_hostkeys.XXXXXX"

static char dir[sizeof(DIR)], known[sizeof(DIR) + 16];
static char line[KH_ENTRY_MAX + 1];
static uint8_t pub[CRYPTO_SIG_PUB_LEN];
static struct config cfg;

static void setup(void)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	char opt[sizeof(known) + 32];
	struct crypto_sig_key *k;

	log_set_level(LOG_ERR);
	assert(crypto_init() == 0);
	strcpy(dir, DIR);
	assert(mkdtemp(dir));
	snprintf(known, sizeof(known), "%s/known_hosts", dir);
	assert(crypto_sig_key_generate(&k, priv, sizeof(priv)) == 0);
	assert(crypto_sig_key_public(k, pub, sizeof(pub)) == 0);
	crypto_sig_key_free(k);
	mem_wipe(priv, sizeof(priv));
	assert(kh_entry(line, HOST, pub, false) == 0);
	config_init(&cfg);
	snprintf(opt, sizeof(opt), "UserKnownHostsFile %s", known);
	assert(config_option(&cfg, opt) == 0);
	assert(config_option(&cfg, "UpdateHostKeys yes") == 0);
	assert(config_target(&cfg, HOST, NULL, dir, "u") == 0);
	assert(config_finish(&cfg) == 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct hostkeys h = { 0 };
	struct conn c = { 0 };
	static bool ready;
	uint8_t *reply;
	struct rd r;
	size_t n;
	FILE *f;

	if (!ready) {
		setup();
		ready = true;
	}

	if (!size)
		return 0;

	n = data[0] < size - 1 ? data[0] : size - 1;
	f = fopen(known, "w");
	assert(f && fprintf(f, "%s\n", line) > 0);
	fclose(f);
	c.cfg = &cfg;
	strcpy(c.name, HOST);
	c.key = CONN_KEY_KNOWN;
	c.kh.at.file = cfg.user_known_hosts.path[0];
	memcpy(c.host_pub, pub, sizeof(pub));
	packet_init(&c.p);
	c.p.send_kex_done = true;
	c.p.recv_kex_done = true;
	rd_init(&r, data + 1, n);
	if (!hostkeys_offered(&h, &c, &r) && c.n_replies) {
		reply = malloc(size - n);
		assert(reply);
		reply[0] = SSH_MSG_REQUEST_SUCCESS;
		memcpy(reply + 1, data + 1 + n, size - 1 - n);
		assert(hostkeys_proved(&h, &c, reply, size - n) == 0);
		free(reply);
	}

	packet_free(&c.p);

	return 0;
}
