// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "../../src/crypto/internal.h"

TEST(not_run)
{
	uint64_t ns = 1;

	CHECK(crypto_selftest_count() > 0);

	for (size_t i = 0; i < crypto_selftest_count(); i++) {
		CHECK(crypto_selftest_name(i));
		CHECK_EQ(crypto_selftest_result(i, &ns), -EAGAIN);
		CHECK_EQ(ns, 0);
	}

	CHECK(!crypto_selftest_name(crypto_selftest_count()));
	CHECK_EQ(crypto_selftest_result(crypto_selftest_count(), NULL),
		 -EINVAL);
	CHECK_EQ(crypto_selftest_run(0, 0), -EINVAL);
}

TEST(all_pass_at_init)
{
	uint64_t ns;

	CHECK_EQ(crypto_init(), 0);

	for (size_t i = 0; i < crypto_selftest_count(); i++) {
		CHECK_EQ(crypto_selftest_result(i, &ns), 0);
		CHECK(ns > 0);
	}

	CHECK(crypto_version());
}

/* Each test gives a wrong answer when its input or output is broken. */
TEST(each_can_fail)
{
	static const unsigned int brk[] = {
		CRYPTO_SELFTEST_BREAK_INPUT,
		CRYPTO_SELFTEST_BREAK_OUTPUT,
	};

	for (size_t i = 0; i < crypto_selftest_count(); i++) {
		CHECK_EQ(crypto_selftest_run(i, 0), 0);

		for (size_t j = 0; j < 2; j++) {
			int err = crypto_selftest_run(i, brk[j]);

			if (err != -EDOM)
				fprintf(stderr, "%s gave %d with break %u\n",
					crypto_selftest_name(i), err, brk[j]);

			CHECK_EQ(err, -EDOM);
		}
	}
}

TEST(results_kept_after_exit)
{
	crypto_exit();

	for (size_t i = 0; i < crypto_selftest_count(); i++)
		CHECK_EQ(crypto_selftest_result(i, NULL), 0);

	CHECK_EQ(crypto_selftest_run(0, 0), -EINVAL);
}

int main(void)
{
	RUN(not_run);
	RUN(all_pass_at_init);
	RUN(each_can_fail);
	RUN(results_kept_after_exit);

	return test_result();
}
