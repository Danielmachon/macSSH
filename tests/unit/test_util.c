// SPDX-License-Identifier: GPL-3.0-or-later

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "util/log.h"
#include "util/mem.h"

/* Lines and their text: more than the 64 KiB that a pipe holds. */
#define LOG_LINES	200
#define LOG_TEXT	1019
/* A byte of the text, and the text as it is shown: as four, each. */
#define LOG_BYTE	'\1'
#define LOG_SHOWN	(4 * LOG_TEXT)
/* How long their reader lets them wait. */
#define LATE_MS		50
/* How often a signal comes meanwhile. */
#define SIGNAL_US	1000

/* For capture(): log_show(), not a level. */
#define SHOW	(-1)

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
static const char *capture(int level, const char *msg)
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

	if (level == SHOW)
		log_show(msg, strlen(msg));
	else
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

static void ignore_signal(int sig)
{
}

/*
 * More messages than a pipe holds, which nobody reads for a while: none is
 * lost, whether the pipe blocks or not, and whatever signals come. A line
 * is longer than PIPE_BUF, so that a write may take only a part of it.
 */
static void fill_pipe(int flags)
{
	char line[sizeof("macssh: warning: 000\n") + 1 + LOG_SHOWN];
	struct sigaction sa = { .sa_handler = ignore_signal };
	const struct itimerval often = {
		.it_interval.tv_usec = SIGNAL_US, .it_value.tv_usec = SIGNAL_US,
	};
	char text[LOG_TEXT + 1] = "";
	int fds[2], status, n = 0;
	pid_t pid;
	FILE *f;

	memset(text, LOG_BYTE, LOG_TEXT);
	CHECK(sizeof(line) > PIPE_BUF);
	CHECK_EQ(pipe(fds), 0);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		close(fds[0]);
		fcntl(fds[1], F_SETFL, flags);
		dup2(fds[1], STDERR_FILENO);
		sigaction(SIGALRM, &sa, NULL);
		setitimer(ITIMER_REAL, &often, NULL);

		for (int i = 0; i < LOG_LINES; i++)
			log_msg(LOG_WARN, "%03d %s", i, text);

		_exit(0);
	}

	close(fds[1]);
	poll(NULL, 0, LATE_MS);
	f = fdopen(fds[0], "r");

	for (; f && fgets(line, sizeof(line), f); n++) {
		CHECK_EQ(strlen(line), sizeof(line) - 1);
		CHECK_EQ(atoi(line + strlen("macssh: warning: ")), n);
	}

	CHECK_EQ(n, LOG_LINES);
	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK_EQ(status, 0);

	if (f)
		fclose(f);
}

/* A session makes stderr non-blocking, and other programs do not. */
TEST(log_full_pipe)
{
	fill_pipe(O_NONBLOCK);
	fill_pipe(0);
}

/* What a server says to the user: escaped, and whole. */
TEST(log_show)
{
	char big[1500] = "", want[1600];

	CHECK(!strcmp(capture(SHOW, "a\x1b" "b"), "macssh: a\\x1bb\n"));
	CHECK(!strcmp(capture(SHOW, ""), "macssh:\x20\n"));
	memset(big, 'x', sizeof(big) - 1);
	snprintf(want, sizeof(want), "macssh: %s\n", big);
	CHECK(!strcmp(capture(SHOW, big), want));
	log_set_level(LOG_WARN);
	CHECK(!strcmp(capture(SHOW, "quiet"), ""));
	log_set_level(LOG_INFO);
}

/* A part of a text that may be UTF-8, which ends with a character. */
TEST(log_cut)
{
	static const struct {
		const char *text;
		size_t max, n;
	} cuts[] = {
		{ "", 4, 0 }, { "abc", 4, 3 }, { "abcde", 4, 4 },
		{ "abc\xc3\xa9", 4, 3 }, { "ab\xc3\xa9" "c", 4, 4 },
		{ "abc\xc3\xa9", 5, 5 }, { "ab\xe2\x82\xac", 4, 2 },
		{ "ab\xf0\x9f\x98\x80", 5, 2 },
		/* No UTF-8, but there is always a part. */
		{ "\x80\x80\x80\x80\x80", 4, 1 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cuts); i++)
		CHECK_EQ(log_cut(cuts[i].text, strlen(cuts[i].text),
				 cuts[i].max), cuts[i].n);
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

	/* A long text for the user is not split within a character. */
	for (size_t n = 1018; n < 1026; n++) {
		char text[1100] = "", want[1200];

		memset(text, 'x', n);
		memcpy(text + n, "\xf0\x9f\x90\xa7yz", 6);
		snprintf(want, sizeof(want), "macssh: %s\n", text);
		CHECK(!strcmp(capture(SHOW, text), want));
	}

	/* Off: every byte past ASCII escaped. */
	log_set_utf8(false);
	CHECK(!strcmp(capture(LOG_INFO, "S\xc3\xb8"), "macssh: S\\xc3\\xb8\n"));
}

int main(void)
{
	RUN(mem_wipe);
	RUN(array_size);
	RUN(log_levels);
	RUN(log_full_pipe);
	RUN(log_show);
	RUN(log_cut);
	RUN(log_escapes);
	RUN(log_utf8);

	return test_result();
}
