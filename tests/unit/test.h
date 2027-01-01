/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_TEST_H
#define MACSSH_TEST_H

/*
 * Minimal unit test support. A test file defines its tests with TEST(),
 * lists them in a main() that calls RUN() for each, and returns
 * test_result().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int test_failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n",	\
				__FILE__, __LINE__, #cond);		\
			test_failures++;				\
		}							\
	} while (0)

#define CHECK_EQ(a, b)		CHECK((a) == (b))
#define CHECK_MEM(a, b, n)	CHECK(memcmp((a), (b), (n)) == 0)

#define TEST(name)	static void test_##name(void)
#define RUN(name)	test_##name()

/*
 * Decode the hex string @s into @out, which holds @max bytes. Returns
 * the number of bytes, or exits on malformed or oversized input.
 */
static inline size_t test_hex(const char *s, unsigned char *out, size_t max)
{
	size_t n = strlen(s) / 2;

	if (strlen(s) % 2 || n > max)
		goto bad;

	for (size_t i = 0; i < n; i++) {
		unsigned int v;

		if (sscanf(s + 2 * i, "%2x", &v) != 1)
			goto bad;

		out[i] = v;
	}

	return n;

bad:
	fprintf(stderr, "bad hex test input: %.40s\n", s);
	exit(EXIT_FAILURE);
}

/*
 * fork(), or the end of the test if there is no child: with its -1 for a
 * process, kill() would reach every one the user has.
 */
static inline pid_t test_fork(void)
{
	pid_t pid = fork();

	if (pid < 0) {
		perror("fork");
		exit(EXIT_FAILURE);
	}

	return pid;
}

static inline int test_result(void)
{
	return test_failures ? EXIT_FAILURE : EXIT_SUCCESS;
}

#endif
