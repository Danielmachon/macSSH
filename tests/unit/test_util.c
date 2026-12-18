// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <unistd.h>

#include "test.h"
#include "util/log.h"
#include "util/mem.h"

TEST(mem_wipe)
{
	uint8_t buf[32];

	memset(buf, 0xa5, sizeof(buf));
	mem_wipe(buf + 8, 16);
	CHECK_EQ(buf[7], 0xa5);
	for (size_t i = 8; i < 24; i++)
		CHECK_EQ(buf[i], 0);
	CHECK_EQ(buf[24], 0xa5);

	mem_wipe(NULL, 16);
}

TEST(array_size)
{
	static const char *const names[] = { "a", "b", "c" };
	uint32_t words[7];

	CHECK_EQ(ARRAY_SIZE(names), 3);
	CHECK_EQ(ARRAY_SIZE(words), 7);
}

/* Run log_msg() with stderr redirected, and return what it printed. */
static const char *capture(enum log_level level, const char *msg)
{
	static char out[2048];
	FILE *tmp = tmpfile();
	int saved = dup(STDERR_FILENO);
	size_t n;

	out[0] = '\0';
	CHECK(tmp && saved >= 0);
	if (!tmp || saved < 0)
		goto out;

	fflush(stderr);
	CHECK(dup2(fileno(tmp), STDERR_FILENO) >= 0);
	log_msg(level, "%s", msg);
	fflush(stderr);
	CHECK(dup2(saved, STDERR_FILENO) >= 0);

	rewind(tmp);
	n = fread(out, 1, sizeof(out) - 1, tmp);
	out[n] = '\0';
out:
	if (saved >= 0)
		close(saved);
	if (tmp)
		fclose(tmp);

	return out;
}

TEST(log_levels)
{
	CHECK_EQ(log_get_level(), LOG_INFO);
	CHECK(!strcmp(capture(LOG_ERR, "bad"), "macssh: error: bad\n"));
	CHECK(!strcmp(capture(LOG_INFO, "hi"), "macssh: hi\n"));
	CHECK(!strcmp(capture(LOG_DEBUG, "quiet"), ""));

	log_set_level(LOG_TRACE);
	CHECK(!strcmp(capture(LOG_TRACE, "x"), "macssh: trace: x\n"));

	log_set_level(LOG_TRACE + 5);
	CHECK_EQ(log_get_level(), LOG_TRACE);

	log_set_level(LOG_ERR);
	CHECK(!strcmp(capture(LOG_WARN, "w"), ""));
	log_set_level(LOG_INFO);
}

TEST(log_escapes)
{
	char want[1100], msg[1500];

	CHECK(!strcmp(capture(LOG_INFO, "a\x1b[2Jb\\c\nd\xc3\xa6"),
		      "macssh: a\\x1b[2Jb\\x5cc\\x0ad\\xc3\\xa6\n"));

	memset(msg, 'x', sizeof(msg) - 1);
	msg[sizeof(msg) - 1] = '\0';
	snprintf(want, sizeof(want), "macssh: %.1023s...\n", msg);
	CHECK(!strcmp(capture(LOG_INFO, msg), want));
}

int main(void)
{
	RUN(mem_wipe);
	RUN(array_size);
	RUN(log_levels);
	RUN(log_escapes);

	return test_result();
}
