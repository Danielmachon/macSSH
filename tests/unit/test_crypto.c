// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "../../src/crypto/internal.h"

TEST(version_check)
{
	CHECK(!crypto_version_ok(0x30000000UL));
	CHECK(!crypto_version_ok(0x304000f0UL));
	CHECK(crypto_version_ok(0x30500000UL));
	CHECK(crypto_version_ok(0x305000a0UL));
	CHECK(crypto_version_ok(0x40000000UL));
}

TEST(init_and_exit)
{
	CHECK_EQ(crypto_init(), 0);
	CHECK(crypto_libctx());
	CHECK_EQ(crypto_init(), 0);
	crypto_exit();
	CHECK(!crypto_libctx());
	crypto_exit();
	CHECK_EQ(crypto_init(), 0);
}

TEST(random)
{
	uint8_t a[64] = { 0 }, b[64] = { 0 }, zero[64] = { 0 };

	CHECK_EQ(crypto_random(a, sizeof(a)), 0);
	CHECK_EQ(crypto_random(b, sizeof(b)), 0);
	CHECK(memcmp(a, zero, sizeof(a)));
	CHECK(memcmp(a, b, sizeof(a)));
	CHECK_EQ(crypto_random(NULL, 0), 0);
}

TEST(memeq)
{
	uint8_t a[33], b[33];

	memset(a, 0x5a, sizeof(a));
	memcpy(b, a, sizeof(b));
	CHECK(crypto_memeq(a, b, sizeof(a)));
	CHECK(crypto_memeq(a, b, 0));

	for (size_t i = 0; i < sizeof(a); i++) {
		b[i] ^= 0x01;
		CHECK(!crypto_memeq(a, b, sizeof(a)));
		b[i] ^= 0x01;
	}
}

int main(void)
{
	RUN(version_check);
	RUN(init_and_exit);
	RUN(random);
	RUN(memeq);
	crypto_exit();

	return test_result();
}
