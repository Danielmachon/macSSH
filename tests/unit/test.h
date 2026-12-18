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

static inline int test_result(void)
{
	return test_failures ? EXIT_FAILURE : EXIT_SUCCESS;
}

#endif
