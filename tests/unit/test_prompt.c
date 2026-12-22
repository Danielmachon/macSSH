// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "client/prompt.h"
#include "util/mem.h"

#define FP		"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
#define QUESTION	"Are you sure you want to continue connecting " \
			"(yes/no/[fingerprint])? "
#define AGAIN		"Please type 'yes', 'no' or the fingerprint: "

/* What the prompt wrote. */
static char shown[16384];
static size_t shown_len;

/*
 * Ask, with the @len bytes of @in typed and then the end of input.
 * What was asked is in shown.
 */
static int answer_n(const char *in, size_t len)
{
	int sv[2], ret;
	ssize_t n;

	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	CHECK_EQ(write(sv[1], in, len), (ssize_t)len);
	CHECK_EQ(shutdown(sv[1], SHUT_WR), 0);
	ret = prompt_host_key(sv[0], FP);
	close(sv[0]);
	shown_len = 0;
	while ((n = read(sv[1], shown + shown_len,
			 sizeof(shown) - 1 - shown_len)) > 0)
		shown_len += n;

	shown[shown_len] = '\0';
	close(sv[1]);

	return ret;
}

static int answer(const char *in)
{
	return answer_n(in, strlen(in));
}

static int count(const char *what)
{
	int n = 0;

	for (const char *p = shown; (p = strstr(p, what)); p += strlen(what))
		n++;

	return n;
}

TEST(yes)
{
	static const char *const yes[] = {
		"yes\n", "YES\n", "Yes\n", " \tyes \r\n", FP "\n",
		" " FP "\r\n",
	};

	for (size_t i = 0; i < ARRAY_SIZE(yes); i++) {
		CHECK_EQ(answer(yes[i]), PROMPT_YES);
		CHECK(!strcmp(shown, QUESTION));
	}
}

TEST(no)
{
	static const char *const no[] = {
		"no\n", "NO\n", " no\r\n", "\n", " \t\r\n", "", "yes",
	};

	for (size_t i = 0; i < ARRAY_SIZE(no); i++) {
		CHECK_EQ(answer(no[i]), PROMPT_NO);
		CHECK(!strncmp(shown, QUESTION, strlen(QUESTION)));
		CHECK_EQ(count(AGAIN), 0);
	}

	/* The end of input ends the line the question left open. */
	CHECK_EQ(answer(""), PROMPT_NO);
	CHECK(!strcmp(shown, QUESTION "\n"));
}

/* Anything else asks again. */
TEST(again)
{
	static const char *const again[] = {
		"y\n", "yess\n", "yes please\n", "ja\n", "n\n", "nope\n",
		"no way\n",
		/* The fingerprint is not taken in another case or cut. */
		"sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n",
		"SHA256:47deqpj8hbsa+/timw+5jceuqerkm5nmpjwzg3hsufu\n",
		"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF\n",
		"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n",
	};
	char text[128];

	for (size_t i = 0; i < ARRAY_SIZE(again); i++) {
		snprintf(text, sizeof(text), "%syes\n", again[i]);
		CHECK_EQ(answer(text), PROMPT_YES);
		CHECK(!strcmp(shown, QUESTION AGAIN));
		snprintf(text, sizeof(text), "%sno\n", again[i]);
		CHECK_EQ(answer(text), PROMPT_NO);
		snprintf(text, sizeof(text), "%s", again[i]);
		CHECK_EQ(answer(text), PROMPT_NO);
		CHECK(!strcmp(shown, QUESTION AGAIN "\n"));
	}

	CHECK_EQ(answer("a\nb\nc\nyes\n"), PROMPT_YES);
	CHECK_EQ(count(AGAIN), 3);
}

/* A line too long or with a NUL is no answer, however it starts. */
TEST(not_an_answer)
{
	static char text[4096];
	size_t n;

	/* 1023 bytes are read, 1024 are too many. */
	memset(text, ' ', 1020);
	memcpy(text + 1020, "yes\n", 4);
	CHECK_EQ(answer_n(text, 1024), PROMPT_YES);
	memset(text, ' ', 1021);
	memcpy(text + 1021, "yes\nno\n", 7);
	CHECK_EQ(answer_n(text, 1028), PROMPT_NO);
	CHECK_EQ(count(AGAIN), 1);
	memset(text, 'y', 3000);
	memcpy(text + 3000, "\nyes\n", 5);
	CHECK_EQ(answer_n(text, 3005), PROMPT_YES);
	CHECK_EQ(count(AGAIN), 1);

	n = sizeof("yes\0x\nno\n") - 1;
	CHECK_EQ(answer_n("yes\0x\nno\n", n), PROMPT_NO);
	CHECK_EQ(count(AGAIN), 1);
	n = sizeof("\0\nyes\n") - 1;
	CHECK_EQ(answer_n("\0\nyes\n", n), PROMPT_YES);
	CHECK_EQ(count(AGAIN), 1);
}

/* Read the terminal @fd until @what is shown: 0, or -1 if it is not. */
static int wait_for(int fd, const char *what)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	char text[4096];
	size_t n = 0;

	while (n + 1 < sizeof(text) && poll(&p, 1, 5000) == 1) {
		ssize_t got = read(fd, text + n, sizeof(text) - 1 - n);

		if (got <= 0)
			break;

		n += got;
		text[n] = '\0';

		if (strstr(text, what))
			return 0;
	}

	return -1;
}

/* Type @s on @fd: 0, or -1 if it cannot. */
static int type(int fd, const char *s)
{
	return write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : -1;
}

/*
 * On a terminal, what was typed before a question is dropped: here
 * "yes" typed early, and a second line of a paste before the question
 * is put again.
 */
TEST(typed_ahead)
{
	int master, slave;
	pid_t pid;

	CHECK_EQ(openpty(&master, &slave, NULL, NULL, NULL), 0);
	CHECK_EQ(type(master, "yes\n"), 0);
	CHECK_EQ(wait_for(master, "yes"), 0);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		if (wait_for(master, "? ") || type(master, "maybe\nyes\n") ||
		    wait_for(master, "fingerprint: ") || type(master, "no\n"))
			_exit(EXIT_FAILURE);

		_exit(EXIT_SUCCESS);
	}

	CHECK_EQ(prompt_host_key(slave, FP), PROMPT_NO);
	{
		int status;

		CHECK_EQ(waitpid(pid, &status, 0), pid);
		CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	}

	close(slave);
	close(master);
}

TEST(errors)
{
	int fd = open("/dev/null", O_WRONLY);

	/* Cannot read the answer. */
	CHECK(fd >= 0);
	CHECK_EQ(prompt_host_key(fd, FP), -EBADF);
	close(fd);

	/* Cannot write the question. */
	fd = open("/dev/full", O_RDWR);
	if (fd >= 0) {
		CHECK_EQ(prompt_host_key(fd, FP), -ENOSPC);
		CHECK_EQ(prompt_say(fd, "x"), -ENOSPC);
		close(fd);
	}

	CHECK_EQ(prompt_say(-1, "x"), -EBADF);
}

/* What prompt_say(@text) shows. */
static void say(const char *text)
{
	ssize_t n;
	int p[2];

	CHECK_EQ(pipe(p), 0);
	CHECK_EQ(prompt_say(p[1], "%s", text), 0);
	close(p[1]);
	n = read(p[0], shown, sizeof(shown) - 1);
	shown[n > 0 ? n : 0] = '\0';
	close(p[0]);
}

TEST(say)
{
	static char text[2048];

	say("The authenticity of host 'h' cannot be established.");
	CHECK(!strcmp(shown,
		      "The authenticity of host 'h' cannot be established.\n"));

	/* Nothing from a file can move the cursor or make a line. */
	say("a\x1b[2Jb\nc\r\\d\x7f\x80\xff~ x");
	CHECK(!strcmp(shown,
		      "a\\x1b[2Jb\\x0ac\\x0d\\x5cd\\x7f\\x80\\xff~ x\n"));

	/* Cut at 1023 bytes, each shown in full. */
	memset(text, 'a', sizeof(text) - 1);
	say(text);
	CHECK_EQ(strlen(shown), 1024);
	memset(text, '\x01', sizeof(text) - 1);
	say(text);
	CHECK_EQ(strlen(shown), 4 * 1023 + 1);
	CHECK_EQ(shown[strlen(shown) - 1], '\n');
}

int main(void)
{
	signal(SIGPIPE, SIG_IGN);
	RUN(yes);
	RUN(no);
	RUN(again);
	RUN(not_an_answer);
	RUN(typed_ahead);
	RUN(errors);
	RUN(say);

	return test_result();
}
