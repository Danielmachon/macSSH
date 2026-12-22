// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "client/hostkey.h"
#include "util/base64.h"
#include "util/mem.h"

/* The blob before the key: its name and the key's length. */
#define BLOB_HEADER	(HOSTKEY_BLOB_LEN - CRYPTO_SIG_PUB_LEN)
/* Bytes put after a blob, a byte in its name, its key length's last. */
#define TRAILING	3
#define NAME_BYTE	(BUF_U32_LEN + 6)
#define KEY_LEN_BYTE	(BLOB_HEADER - 1)
/* A character of the base64 to break, and one group of it. */
#define BAD_CHAR	100
#define B64_GROUP	4

/*
 * A host key made by OpenSSH 10.6p2's ssh-keygen -t mldsa44-ed25519,
 * and its fingerprint from ssh-keygen -l.
 */
static const char key_b64[] =
	"AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAu4gJLybsN2UDXxoY6OYJGL5sSQV6"
	"tYTOCaFNKJSWzoqIiVaQvfN6o2PEZw/xYW1yA69NmC/Vc7vxZRpJxoJVggLOMBDV"
	"yhlUqcLjJHp2YMRpcuH0OH4bfA6segpQoyvI/kVye5cBPyeflf1NsaqBox8Wihb5"
	"xhSwUFKC7ZyX0aLcwNZ5F8oN3Kb+aG2iDYGTbsTotgtXCdN8G0eLon9aDv2kZ5/T"
	"zZwGhVq+akghp7yX2KVGgOSHkqIHN+ywtBP0eimAqNDV534afhsajouWjliKg0fv"
	"xaEH/Cejl67kfZgcsCzmtdJkRX14ZJ6S7dw4dRQ33An0Se5JsXE+yL3bRoD5cQ3C"
	"7XqucibKxGc5hR7ppZGkYJhvkzzdGBsFo61EJtOM8oyjMrwJR1tlaeIHasPxAkcj"
	"JIocpB2zFelqwymxbIO1yfmDZYkGMKfZzkqU8/h+KDu4QXWjwshnxnEqQxybdkNB"
	"6Kyz5+A74c6mCJQjelRmLp3dAKDk7DHjH+8n4ol/prGeRDuFGiJ6FZKhy535O9wl"
	"twBTWdQ7X+1K7d7LkYrdLCONcNd5kZ29jwkhyJrvJ/z9UJ3EIcGac5kzMG2Sg3lN"
	"bPOC4CD4TwYbotITUt5PmA8ifjzDxrgODyRdCkWc6/Z8Q2krGNTJfvkwxKj24HdQ"
	"JolLwRH1457NMhnoFdp+xfqUfcsGvsHoS2HTU0WwOGQEq0j69ZRmCYepBUjgqmY1"
	"k7EyrL+cru/40uiyoSz14QL0c4D70a3rmpvXv4tPhnohvAQ546H45sz53hMpdGlH"
	"RDdWO7O/XzXI8QH7R503YjzjkgyK6me8tN7Cag8uqShcTtO2wwxOsiehIQ+R4v7w"
	"V4MeFhM0K0FvhNxiGAih2COsQ3Y+fVvdZzc3JSpTL328wAuvufdqWm4I43Xw8Gz4"
	"rDemKjYzwMYseXMyOISyPj+AAsz7tjZG5bYFQwENQa6R0IPWSmweH4nfCS2Gni7s"
	"Wz21UJrsp4Th9bBu6LRcaZmg1j3YXZaGbgHmksc0FfuTk1r4JgnEc5WM8nYgwnxu"
	"C1A9mPz+gw6NQpM8EKGFxVE5bK4UsU3UDkOJonjpCyLIprz+alENISXxSlZu2stc"
	"5j5KDHAvXRyvmP6vHYkWDtjV0gv+99ods3HvvXJ+nTcjuUDiayTFFGS0d7jYgCwQ"
	"QsST+qQ0UGt6xvLHtRTW+oTqrsEzx9jsenTM+Kv1A731NY/G0IT8VGFXaNwIkFb+"
	"6as9WG33zuo7KcHprJ93bYvO2EK0d7wWAAdmbODxIk1T5V83yAF3TFNxR34JC/D+"
	"L/3iCpWg2cbpSpYuWE3Sp7JYdX621J9G+Fy6auPPk0Lo0ZC78QeBTo3lxKlbuQ4r"
	"44DJ9IohkiozVumxgV5eItlq1s67bhrRAAy/m0nXiSkHQAfduB2SGZHC9CvdqFlS"
	"akjhcDOsulSy6cwmhX1QyvUAW0FmPD1lAGWoqXShIgFVpG+EI0dDHeN6aanUEcoE"
	"TS1q/4dv/8jYjcT8ts0UnrySk97uwkk/evjpKYTv0e+h/Rn51rxFYaZg+aT9u0Jb"
	"80zIY9cPmMcXDmPKPaAlFUr9aIbPnYbxWlaKg0BHhwS053zgeUitv/7cx/5yagXw"
	"fzmxCMwuu036ku4atoH/JhF03r4hFa8AQT2VUkXsDYJ9/jsd4+d+7sYWI+dlf/1L"
	"0u4KcoAVm+rMhCRO9zulS7DoR0JvPunFl6H9RIZtW/PLMb9AimgK11k/BvqjvQs5"
	"zfnsh5tuD6aHhEBq7/gCfYUobiNz+OMMOeKf";
static const char key_fp[] =
	"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZM";

TEST(openssh_key)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN], blob[HOSTKEY_BLOB_LEN];
	char b64[HOSTKEY_BASE64_SIZE], fp[HOSTKEY_FP_SIZE];

	CHECK_EQ(strlen(key_b64), HOSTKEY_BASE64_SIZE - 1);
	CHECK_EQ(hostkey_from_base64(key_b64, strlen(key_b64), pub), 0);
	CHECK_EQ(hostkey_base64(pub, b64), 0);
	CHECK(!strcmp(b64, key_b64));
	CHECK_EQ(hostkey_fingerprint(pub, fp), 0);
	CHECK(!strcmp(fp, key_fp));
	CHECK_EQ(strlen(fp), HOSTKEY_FP_SIZE - 1);

	hostkey_blob(pub, blob);
	CHECK_MEM(blob, "\0\0\0\x13ssh-mldsa44-ed25519\0\0\x05\x40",
		  BLOB_HEADER);
	CHECK_MEM(blob + BLOB_HEADER, pub, sizeof(pub));
}

/* Re-encode a changed blob and check that it is refused. */
static void check_refused(const uint8_t *blob, size_t len)
{
	char b64[BASE64_SIZE(HOSTKEY_BLOB_LEN + TRAILING)];
	uint8_t pub[CRYPTO_SIG_PUB_LEN];

	CHECK_EQ(base64_encode(b64, sizeof(b64), blob, len, true), 0);
	CHECK_EQ(hostkey_from_base64(b64, strlen(b64), pub), -EBADMSG);
}

/* What is taken as a fingerprint: just what hostkey_fingerprint() gives. */
TEST(is_fingerprint)
{
	static const char *const bad[] = {
		"", "SHA256:", "mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZM",
		"sha256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZM",
		"SHA512:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZM",
		"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZM=",
		"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZ",
		"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZN",
		"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZ=",
		/* Good base64, of 31 bytes. */
		"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLQ=",
		"SHA256:mb2/mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhRO LZ",
		"SHA256:mb2_mRE0yTLimxaegQmI/7YT4jIp5PfeuDBzbhROLZM",
	};

	CHECK(hostkey_is_fingerprint(key_fp));

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		if (hostkey_is_fingerprint(bad[i]))
			fprintf(stderr, "taken: \"%s\"\n", bad[i]);

		CHECK(!hostkey_is_fingerprint(bad[i]));
	}
}

TEST(refused)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN], blob[HOSTKEY_BLOB_LEN + TRAILING];
	char b64[HOSTKEY_BASE64_SIZE];

	CHECK_EQ(hostkey_from_base64(key_b64, strlen(key_b64), pub), 0);
	hostkey_blob(pub, blob);

	/* Short, long, another name, another key length. */
	check_refused(blob, HOSTKEY_BLOB_LEN - 1);
	memset(blob + HOSTKEY_BLOB_LEN, 0, TRAILING);
	check_refused(blob, HOSTKEY_BLOB_LEN + TRAILING);
	blob[NAME_BYTE] ^= 1;
	check_refused(blob, HOSTKEY_BLOB_LEN);
	blob[NAME_BYTE] ^= 1;
	blob[KEY_LEN_BYTE] ^= 1;
	check_refused(blob, HOSTKEY_BLOB_LEN);
	blob[KEY_LEN_BYTE] ^= 1;
	check_refused(blob, 0);

	/* Not base64, or cut short. */
	memcpy(b64, key_b64, sizeof(b64));
	b64[BAD_CHAR] = '*';
	CHECK_EQ(hostkey_from_base64(b64, strlen(b64), pub), -EBADMSG);
	CHECK_EQ(hostkey_from_base64(key_b64, strlen(key_b64) - B64_GROUP,
				     pub), -EBADMSG);
	CHECK_EQ(hostkey_from_base64("", 0, pub), -EBADMSG);
}

int main(void)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN] = { 0 };
	char fp[HOSTKEY_FP_SIZE] = "x";

	/* A failed fingerprint is an empty string, not garbage. */
	CHECK_EQ(hostkey_fingerprint(pub, fp), -EINVAL);
	CHECK_EQ(fp[0], '\0');

	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(openssh_key);
	RUN(is_fingerprint);
	RUN(refused);
	crypto_exit();

	return test_result();
}
