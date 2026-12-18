// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/crypto.h"
#include "util/log.h"

static void print_usage(FILE *f)
{
	fprintf(f, "usage: macssh [-h] [-V] [--selftest]\n");
}

/* What went wrong in a self-test: -EDOM is a wrong answer. */
static const char *selftest_error(int err)
{
	return err == -EDOM ? "wrong answer" : strerror(-err);
}

/* Name the self-tests that failed. */
static void log_selftest_failures(void)
{
	for (size_t i = 0; i < crypto_selftest_count(); i++) {
		int err = crypto_selftest_result(i, NULL);

		if (err)
			log_err("self-test %s failed: %s",
				crypto_selftest_name(i), selftest_error(err));
	}
}

/* Say why the crypto library cannot be used. */
static void log_crypto_error(int err)
{
	switch (err) {
	case -ENOTSUP:
		log_err("%s lacks what macssh needs: OpenSSL 3.5 or newer with "
			"ML-KEM-768, X25519, ML-DSA-44, Ed25519, AES-256-GCM "
			"and ChaCha20-Poly1305", crypto_version());
		break;
	case -EDOM:
		log_selftest_failures();
		log_err("the crypto self-tests failed, so %s cannot be "
			"trusted; refusing to start", crypto_version());
		break;
	default:
		log_err("cannot set up %s: %s", crypto_version(),
			strerror(-err));
		break;
	}
}

/*
 * Set up the crypto library, which runs the self-tests. macssh must not
 * go on if this fails.
 */
static int crypto_start(void)
{
	int err = crypto_init();

	if (err)
		log_crypto_error(err);

	return err;
}

/* Every self-test with its result and time. */
static int run_selftest(void)
{
	uint64_t total = 0;
	size_t passed = 0, n = crypto_selftest_count();
	int err = crypto_init();

	printf("macssh %s, %s\n", MACSSH_VERSION, crypto_version());
	/* -EDOM is a failed self-test, which the list below names. */
	if (err && err != -EDOM) {
		log_crypto_error(err);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < n; i++) {
		uint64_t ns;
		int ret = crypto_selftest_result(i, &ns);

		total += ns;
		if (!ret)
			passed++;
		printf("  %-4s  %-26s %8.3f ms%s%s\n", ret ? "FAIL" : "ok",
		       crypto_selftest_name(i), ns / 1e6, ret ? "  " : "",
		       ret ? selftest_error(ret) : "");
	}
	printf("%zu of %zu self-tests passed in %.3f ms\n", passed, n,
	       total / 1e6);
	if (err)
		log_crypto_error(err);
	crypto_exit();

	return err ? EXIT_FAILURE : EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
	enum { OPT_SELFTEST = 0x100 };
	static const struct option opts[] = {
		{ "help", no_argument, NULL, 'h' },
		{ "version", no_argument, NULL, 'V' },
		{ "selftest", no_argument, NULL, OPT_SELFTEST },
		{ 0 }
	};
	int c;

	while ((c = getopt_long(argc, argv, "hV", opts, NULL)) != -1) {
		switch (c) {
		case 'h':
			print_usage(stdout);
			return EXIT_SUCCESS;
		case 'V':
			printf("macssh %s\n", MACSSH_VERSION);
			return EXIT_SUCCESS;
		case OPT_SELFTEST:
			return run_selftest();
		default:
			print_usage(stderr);
			return EXIT_FAILURE;
		}
	}

	if (crypto_start())
		return EXIT_FAILURE;
	crypto_exit();
	print_usage(stderr);

	return EXIT_FAILURE;
}
