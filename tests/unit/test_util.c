// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <unistd.h>

#include "test.h"
#include "util/log.h"
#include "util/match.h"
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
	int saved;
	size_t n;

	saved = dup(STDERR_FILENO);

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

	/* OpenSSH's words, a level each. */
	log_set_level(LOG_DEBUG2);
	CHECK(!strcmp(capture(LOG_VERBOSE, "v"), "macssh: v\n"));
	CHECK(!strcmp(capture(LOG_DEBUG, "x"), "macssh: debug1: x\n"));
	CHECK(!strcmp(capture(LOG_DEBUG2, "y"), "macssh: debug2: y\n"));
	CHECK(!strcmp(capture(LOG_DEBUG3, "z"), ""));
	log_set_level(LOG_DEBUG3);
	CHECK(!strcmp(capture(LOG_DEBUG3, "z"), "macssh: debug3: z\n"));
	log_set_level(LOG_INFO);
	CHECK(!strcmp(capture(LOG_VERBOSE, "v"), ""));

	log_set_level(LOG_DEBUG3 + 5);
	CHECK_EQ(log_get_level(), LOG_DEBUG3);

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

/* With UTF-8 on, @in is shown as @want, the escapes doubled here. */
static void shows(const char *in, const char *want)
{
	char line[2048];

	snprintf(line, sizeof(line), "macssh: %s\n", want);

	if (strcmp(capture(LOG_INFO, in), line))
		fprintf(stderr, "for \"%s\": %s", want, capture(LOG_INFO, in));

	CHECK(!strcmp(capture(LOG_INFO, in), line));
}

static void as_is(const char *in)
{
	shows(in, in);
}

TEST(log_utf8)
{
	log_set_utf8(true);

	/* Two, three and four bytes, and the edges of each. */
	as_is("S\xc3\xb8ren Gr\xc3\xbc\xc3\x9f");
	as_is("\xe2\x82\xac \xf0\x9f\x94\x91");
	as_is("\xc2\xa0\xdf\xbf\xe0\xa0\x80\xef\xbf\xbf");
	as_is("\xf0\x90\x80\x80\xf4\x8f\xbf\xbf");

	/* Next to the hidden ones. */
	as_is("\xe2\x80\x8a\xe2\x80\xa7\xe2\x80\xaf\xe2\x81\x9f\xe2\x81\xa5");
	as_is("\xe2\x81\xaa\xef\xbb\xbe\xef\xbc\x80\xf3\x9f\xbf\xbf");
	as_is("\xf3\xa0\x82\x80");

	/* C1 controls: CSI, and U+0080 and U+009F. */
	shows("a\xc2\x9b" "2J", "a\\xc2\\x9b2J");
	shows("\xc2\x80\xc2\x9f", "\\xc2\\x80\\xc2\\x9f");

	/* Bidirectional marks, embeddings, overrides, isolates; LS, PS. */
	shows("\xd8\x9c", "\\xd8\\x9c");
	shows("\xe2\x80\x8e\xe2\x80\x8f", "\\xe2\\x80\\x8e\\xe2\\x80\\x8f");
	shows("\xe2\x80\xa8\xe2\x80\xa9\xe2\x80\xaa\xe2\x80\xae",
	      "\\xe2\\x80\\xa8\\xe2\\x80\\xa9\\xe2\\x80\\xaa\\xe2\\x80\\xae");
	shows("\xe2\x81\xa6\xe2\x81\xa9", "\\xe2\\x81\\xa6\\xe2\\x81\\xa9");

	/* Invisible: zero width space and joiners, word joiner, BOM, tags. */
	shows("\xe2\x80\x8b\xe2\x80\x8d", "\\xe2\\x80\\x8b\\xe2\\x80\\x8d");
	shows("\xe2\x81\xa0\xe2\x81\xa4", "\\xe2\\x81\\xa0\\xe2\\x81\\xa4");
	shows("\xef\xbb\xbf", "\\xef\\xbb\\xbf");
	shows("\xf3\xa0\x80\x80\xf3\xa0\x81\xbf",
	      "\\xf3\\xa0\\x80\\x80\\xf3\\xa0\\x81\\xbf");

	/* Overlong forms, surrogates, past U+10FFFF, five bytes. */
	shows("\xc0\xaf\xc1\xbf", "\\xc0\\xaf\\xc1\\xbf");
	shows("\xe0\x80\xaf\xe0\x9f\xbf", "\\xe0\\x80\\xaf\\xe0\\x9f\\xbf");
	shows("\xf0\x8f\xbf\xbf", "\\xf0\\x8f\\xbf\\xbf");
	shows("\xed\xa0\x80\xed\xbf\xbf", "\\xed\\xa0\\x80\\xed\\xbf\\xbf");
	shows("\xf4\x90\x80\x80\xf5\x80\x80\x80",
	      "\\xf4\\x90\\x80\\x80\\xf5\\x80\\x80\\x80");
	shows("\xf8\x88\x80\x80\x80", "\\xf8\\x88\\x80\\x80\\x80");

	/* Cut short, alone, or broken by another byte. */
	shows("x\xc3", "x\\xc3");
	shows("\x80x\xbf", "\\x80x\\xbf");
	shows("\xe2\x82x\xf0\x9f\x94", "\\xe2\\x82x\\xf0\\x9f\\x94");
	shows("\xc3\xc3\xb8", "\\xc3\xc3\xb8");

	/* ASCII controls, DEL and the backslash as before. */
	shows("\x1b[2J\x7f\\\n", "\\x1b[2J\\x7f\\x5c\\x0a");

	/* Off: every byte past ASCII escaped. */
	log_set_utf8(false);
	CHECK(!strcmp(capture(LOG_INFO, "S\xc3\xb8"), "macssh: S\\xc3\\xb8\n"));
}

/* Pattern lists as OpenSSH's match_pattern_list() takes them. */
TEST(match_list)
{
	char *list = malloc(MATCH_PATTERN_MAX + 1 + sizeof(",*"));
	static const struct {
		const char *list, *s;
		bool fold;
		enum match_list want;
	} cases[] = {
		{ "a,b", "b", false, MATCH_FOUND },
		{ "a,b", "c", false, MATCH_NONE },
		{ "*,!b", "b", false, MATCH_NEGATED },
		{ "!b,*", "a", false, MATCH_FOUND },
		{ "use*", "UseKeychain", false, MATCH_NONE },
		{ "use*", "UseKeychain", true, MATCH_FOUND },
		{ "a,", "", false, MATCH_NONE },
		{ ",a", "", false, MATCH_FOUND },
		{ "", "", false, MATCH_NONE },
		{ "!", "", false, MATCH_NEGATED },
		{ "?b*", "ab", false, MATCH_FOUND },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		enum match_list got = match_list(cases[i].list, cases[i].s,
						 cases[i].fold);

		if (got != cases[i].want)
			fprintf(stderr, "%s for %s: %d\n", cases[i].list,
				cases[i].s, got);

		CHECK_EQ(got, cases[i].want);
	}

	/* The longest pattern OpenSSH takes, then one more byte. */
	CHECK(list);

	if (!list)
		return;

	memset(list, 'a', MATCH_PATTERN_MAX);
	strcpy(list + MATCH_PATTERN_MAX, ",*");
	CHECK_EQ(match_list(list, "x", false), MATCH_FOUND);
	memset(list, 'a', MATCH_PATTERN_MAX + 1);
	strcpy(list + MATCH_PATTERN_MAX + 1, ",*");
	CHECK_EQ(match_list(list, "x", false), MATCH_NONE);
	free(list);
}

int main(void)
{
	RUN(mem_wipe);
	RUN(array_size);
	RUN(log_levels);
	RUN(log_escapes);
	RUN(log_utf8);
	RUN(match_list);

	return test_result();
}
