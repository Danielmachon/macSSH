// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "util/base64.h"
#include "util/mem.h"

/* Longest input of the vectors, and room for its base64. */
#define VECTOR_MAX	6
#define VECTOR_B64	BASE64_SIZE(VECTOR_MAX)
/* What a failed decode must leave in its count. */
#define UNTOUCHED	99
/* The round trip covers every length up to a few blocks. */
#define TRIP_MAX	300
#define TRIP_STEP	37
#define TRIP_START	11
/* "Zm\0v": a NUL inside the 4 characters. */
#define NUL_INPUT_LEN	4

/* RFC 4648 section 10. */
static const struct {
	const char *in, *padded, *bare;
} vectors[] = {
	{ "", "", "" },
	{ "f", "Zg==", "Zg" },
	{ "fo", "Zm8=", "Zm8" },
	{ "foo", "Zm9v", "Zm9v" },
	{ "foob", "Zm9vYg==", "Zm9vYg" },
	{ "fooba", "Zm9vYmE=", "Zm9vYmE" },
	{ "foobar", "Zm9vYmFy", "Zm9vYmFy" },
};

TEST(vectors)
{
	for (size_t i = 0; i < ARRAY_SIZE(vectors); i++) {
		const char *in = vectors[i].in;
		size_t len, n = UNTOUCHED;
		uint8_t dec[VECTOR_MAX];
		char enc[VECTOR_B64];

		len = strlen(in);
		CHECK_EQ(base64_len(len, true), strlen(vectors[i].padded));
		CHECK_EQ(base64_len(len, false), strlen(vectors[i].bare));
		CHECK_EQ(base64_encode(enc, sizeof(enc), in, len, true), 0);
		CHECK(!strcmp(enc, vectors[i].padded));
		CHECK_EQ(base64_encode(enc, sizeof(enc), in, len, false), 0);
		CHECK(!strcmp(enc, vectors[i].bare));
		CHECK_EQ(base64_decode(dec, sizeof(dec), &n, vectors[i].padded,
				       strlen(vectors[i].padded)), 0);
		CHECK_EQ(n, len);
		CHECK_MEM(dec, in, len);
	}
}

TEST(alphabet)
{
	static const char text[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				   "abcdefghijklmnopqrstuvwxyz0123456789+/";
	static const uint8_t all[] = {
		0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30,
		0xd3, 0x8f, 0x41, 0x14, 0x93, 0x51, 0x55, 0x97, 0x61, 0x96,
		0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7,
		0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3,
		0x5d, 0xb7, 0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf,
	};
	uint8_t dec[sizeof(all)];
	char enc[sizeof(text)];
	size_t n;

	CHECK_EQ(base64_encode(enc, sizeof(enc), all, sizeof(all), true), 0);
	CHECK(!strcmp(enc, text));
	CHECK_EQ(base64_decode(dec, sizeof(dec), &n, text, strlen(text)), 0);
	CHECK_EQ(n, sizeof(all));
	CHECK_MEM(dec, all, sizeof(all));
}

/* Every byte value, as the first character of a group, against a search. */
TEST(every_byte)
{
	static const char text[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				   "abcdefghijklmnopqrstuvwxyz0123456789+/";
	uint8_t dec[VECTOR_MAX];

	for (int c = 0; c <= UINT8_MAX; c++) {
		const char *at = c ? memchr(text, c, strlen(text)) : NULL;
		char group[] = { (char)c, 'A', 'A', 'A' };
		size_t n = UNTOUCHED;
		int err;

		err = base64_decode(dec, sizeof(dec), &n, group, sizeof(group));

		if (!at) {
			CHECK_EQ(err, -EBADMSG);
			CHECK_EQ(n, UNTOUCHED);
			continue;
		}

		CHECK_EQ(err, 0);
		CHECK_EQ(n, sizeof(group) - 1);
		CHECK_EQ(dec[0], (uint8_t)((at - text) << 2));
	}

	/* A bad character first still beats too little room. */
	CHECK_EQ(base64_decode(dec, 1, &(size_t){ 0 }, "!AAAAAAA", 8),
		 -EBADMSG);
	CHECK_EQ(base64_decode(dec, 1, &(size_t){ 0 }, "AAAAAAAA", 8),
		 -EMSGSIZE);
}

TEST(malformed)
{
	static const char *const bad[] = {
		"Zg=", "Zg", "Z", "Zh==", "Zm9=", "Z===", "====", "Zg==Zg==",
		"=Zg=", "Zm=v", "Zm9v\n", " Zm9v", "Zm 9", "Zm9-", "Zm9_",
		"Zm9vYg", "Zm9vY", "Zm9\x80", "Zm\0v",
	};
	uint8_t dec[VECTOR_MAX];

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		size_t n = UNTOUCHED, len = strlen(bad[i]);
		char *in;

		if (i == ARRAY_SIZE(bad) - 1)
			len = NUL_INPUT_LEN;

		/* A copy of the exact size, so ASan sees any overread. */
		in = malloc(len);
		CHECK(in);

		if (!in)
			continue;

		memcpy(in, bad[i], len);
		CHECK_EQ(base64_decode(dec, sizeof(dec), &n, in, len),
			 -EBADMSG);
		CHECK_EQ(n, UNTOUCHED);
		free(in);
	}
}

/* Room for exactly what is written, and one byte less. */
TEST(sizes)
{
	static const char six64[] = "Zm9vYmFy", five64[] = "Zm9vYmE=";
	static const char six[] = "foobar", five[] = "fooba";
	size_t len6 = strlen(six), len5 = strlen(five), n;
	size_t room5 = BASE64_BARE_SIZE(sizeof(five) - 1);
	size_t room6 = BASE64_SIZE(sizeof(six) - 1);
	char enc[BASE64_SIZE(sizeof(six) - 1)];
	uint8_t dec[sizeof(six) - 1];

	CHECK_EQ(base64_encode(enc, room6 - 1, six, len6, true), -EMSGSIZE);
	CHECK_EQ(base64_encode(enc, room6, six, len6, true), 0);
	CHECK_EQ(base64_encode(enc, room5 - 1, five, len5, false), -EMSGSIZE);
	CHECK_EQ(base64_encode(enc, room5, five, len5, false), 0);
	CHECK_EQ(base64_decode(dec, len6 - 1, &n, six64, strlen(six64)),
		 -EMSGSIZE);
	CHECK_EQ(base64_decode(dec, len5 - 1, &n, five64, strlen(five64)),
		 -EMSGSIZE);
	CHECK_EQ(base64_decode(dec, len5, &n, five64, strlen(five64)), 0);
	CHECK_EQ(n, len5);
	CHECK_EQ(base64_decode(dec, 0, &n, "", 0), 0);
	CHECK_EQ(n, 0);
}

/* Every length up to a few blocks, with every byte value. */
TEST(round_trip)
{
	uint8_t in[TRIP_MAX], dec[TRIP_MAX];
	char enc[BASE64_SIZE(TRIP_MAX)];

	for (size_t i = 0; i < sizeof(in); i++)
		in[i] = i * TRIP_STEP + TRIP_START;

	for (size_t len = 0; len <= sizeof(in); len++) {
		size_t n;

		CHECK_EQ(base64_encode(enc, sizeof(enc), in, len, true), 0);
		CHECK_EQ(strlen(enc), base64_len(len, true));
		CHECK_EQ(base64_decode(dec, sizeof(dec), &n, enc, strlen(enc)),
			 0);
		CHECK_EQ(n, len);
		CHECK_MEM(dec, in, len);
	}
}

int main(void)
{
	RUN(vectors);
	RUN(alphabet);
	RUN(every_byte);
	RUN(malformed);
	RUN(sizes);
	RUN(round_trip);

	return test_result();
}
