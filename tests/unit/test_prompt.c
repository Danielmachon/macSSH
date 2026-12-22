// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "client/prompt.h"
#include "client/tty.h"
#include "util/mem.h"

#define FP		"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
#define WAIT_MS		5000
/* The end of input, typed: it ends a line half typed, then the input. */
#define EOT		"\x04"
/* What stops the job in the foreground, typed. */
#define SUSP		"\x1a"
/* A test that waits for what does not come is ended. */
#define TEST_S		20
/* A line that is read in two parts. */
#define LONG_LINE	1500

/* A terminal, and what it showed since it was last asked. */
struct term {
	int master, slave;
	char name[256];
	char shown[16384];
	size_t n;
};

/* What the asker was told, how often, and what to ask next. */
struct told {
	struct prompt *p;
	int calls, err, ret;
	char text[PROMPT_ANSWER_MAX];
	size_t len;
	const struct prompt_question *next;
};

static void term_open(struct term *t)
{
	memset(t, 0, sizeof(*t));
	CHECK_EQ(openpty(&t->master, &t->slave, t->name, NULL, NULL), 0);
	CHECK_EQ(fcntl(t->master, F_SETFL, O_NONBLOCK), 0);
}

static void term_close(struct term *t)
{
	close(t->master);
	close(t->slave);
}

static void type_n(struct term *t, const char *s, size_t n)
{
	CHECK_EQ(write(t->master, s, n), (ssize_t)n);
}

static void type(struct term *t, const char *s)
{
	type_n(t, s, strlen(s));
}

/* Read what the terminal shows until @what is there: whether it is. */
static bool shows(struct term *t, const char *what)
{
	struct pollfd pfd = { .fd = t->master, .events = POLLIN };

	while (!strstr(t->shown, what)) {
		ssize_t got;

		if (poll(&pfd, 1, WAIT_MS) != 1)
			return false;

		got = read(t->master, t->shown + t->n,
			   sizeof(t->shown) - 1 - t->n);
		if (got <= 0)
			return false;

		t->n += got;
		t->shown[t->n] = '\0';
	}

	return true;
}

/* Read past what it has shown so far. */
static void forget(struct term *t)
{
	while (read(t->master, t->shown, sizeof(t->shown)) > 0)
		;

	t->n = 0;
	t->shown[0] = '\0';
}

static int told(void *arg, int err, const char *answer, size_t len)
{
	struct told *d = arg;

	d->calls++;
	d->err = err;
	d->len = len;
	CHECK(!answer == !!err);

	/* Closed before the asker hears of it, so that it may ask again. */
	CHECK(!prompt_asking(d->p));

	if (answer) {
		CHECK_EQ(answer[len], '\0');
		memcpy(d->text, answer, len + 1);
	}

	if (d->next) {
		const struct prompt_question *q = d->next;

		d->next = NULL;
		CHECK_EQ(prompt_ask(d->p, q, told, d), 0);
	}

	return d->ret;
}

/* Serve the question until the asker was told @calls times. */
static int serve(struct prompt *p, struct told *d, int calls)
{
	while (d->calls < calls) {
		struct pollfd pfd = prompt_pollfd(p);
		int n = poll(&pfd, 1, WAIT_MS), err;

		/* A stop ends the wait, as transport_poll() tells it. */
		if (n < 0 && errno == EINTR)
			pfd.revents = 0;
		else if (n != 1)
			return -ETIMEDOUT;

		err = prompt_process(p, &pfd);
		if (err)
			return err;
	}

	return 0;
}

/* Ask on @t, type the @len bytes at @s once it shows, and serve. */
static void asked(struct term *t, struct told *d, const char *s, size_t len)
{
	const struct prompt_question q = { .text = "well? ", .echo = true };
	struct prompt p;

	memset(d, 0, sizeof(*d));
	d->p = &p;
	forget(t);
	prompt_init(&p, t->name);
	CHECK_EQ(prompt_ask(&p, &q, told, d), 0);
	CHECK(prompt_asking(&p));
	CHECK(shows(t, "well? "));
	type_n(t, s, len);
	CHECK_EQ(serve(&p, d, 1), 0);
	CHECK_EQ(d->calls, 1);
	CHECK(!prompt_asking(&p));
	CHECK_EQ(prompt_pollfd(&p).fd, -1);
}

static void asked_str(struct term *t, struct told *d, const char *s)
{
	asked(t, d, s, strlen(s));
}

TEST(host_key)
{
	static const struct {
		const char *answer;
		enum prompt_verdict verdict;
	} cases[] = {
		{ "yes", PROMPT_YES }, { "YES", PROMPT_YES },
		{ "Yes", PROMPT_YES }, { " \tyes \r", PROMPT_YES },
		{ FP, PROMPT_YES }, { " " FP "\r", PROMPT_YES },
		{ "no", PROMPT_NO }, { "NO", PROMPT_NO },
		{ " no\r", PROMPT_NO }, { "", PROMPT_NO },
		{ " \t\r", PROMPT_NO },
		{ "y", PROMPT_AGAIN }, { "yess", PROMPT_AGAIN },
		{ "yes please", PROMPT_AGAIN }, { "ja", PROMPT_AGAIN },
		{ "n", PROMPT_AGAIN }, { "nope", PROMPT_AGAIN },
		{ "no way", PROMPT_AGAIN },
		/* The fingerprint is not taken in another case or cut. */
		{ "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		  PROMPT_AGAIN },
		{ "SHA256:47deqpj8hbsa+/timw+5jceuqerkm5nmpjwzg3hsufu",
		  PROMPT_AGAIN },
		{ "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF",
		  PROMPT_AGAIN },
		{ FP "x", PROMPT_AGAIN },
		{ "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		  PROMPT_AGAIN },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++)
		CHECK_EQ(prompt_host_key(cases[i].answer, FP),
			 cases[i].verdict);
}

TEST(answers)
{
	static char text[4096];
	struct told d;
	struct term t;

	term_open(&t);
	asked_str(&t, &d, "an  answer\n");
	CHECK_EQ(d.err, 0);
	CHECK_EQ(d.len, 10);
	CHECK(!strcmp(d.text, "an  answer"));

	/* It is seen as it is typed. */
	CHECK(shows(&t, "well? an  answer\r\n"));
	asked_str(&t, &d, "\n");
	CHECK(!d.err && !d.len);

	/* The end of input, at once or in a line, which it does not end. */
	asked_str(&t, &d, EOT);
	CHECK_EQ(d.err, -ENODATA);
	CHECK(shows(&t, "\r\n"));
	asked_str(&t, &d, "yes" EOT EOT);
	CHECK_EQ(d.err, -ENODATA);

	/* 1023 bytes are taken, 1024 are too many. */
	memset(text, 'y', sizeof(text));
	text[1023] = '\n';
	asked(&t, &d, text, 1024);
	CHECK(!d.err && d.len == 1023);
	text[1023] = 'y';
	text[1024] = '\n';
	asked(&t, &d, text, 1025);
	CHECK_EQ(d.err, -EMSGSIZE);
	text[1024] = 'y';
	text[3000] = '\n';
	asked(&t, &d, text, 3001);
	CHECK_EQ(d.err, -EMSGSIZE);

	/* With a NUL it is no answer, however it starts. */
	asked(&t, &d, "yes\0x\n", 6);
	CHECK_EQ(d.err, -EMSGSIZE);
	asked(&t, &d, "\0\n", 2);
	CHECK_EQ(d.err, -EMSGSIZE);
	term_close(&t);
}

/*
 * What was typed before a question is dropped: "yes" typed early, and
 * the second line of a paste before the question is put again.
 */
TEST(typed_ahead)
{
	const struct prompt_question q = { .text = "first? ", .echo = true };
	const struct prompt_question again = {
		.text = "second? ", .echo = true,
	};
	struct told d = { 0 };
	struct prompt p;
	struct term t;

	term_open(&t);
	type(&t, "early\n");
	CHECK(shows(&t, "early"));
	prompt_init(&p, t.name);
	d.p = &p;
	d.next = &again;
	CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);
	CHECK(shows(&t, "first? "));
	type(&t, "maybe\nyes\n");
	CHECK_EQ(serve(&p, &d, 1), 0);
	CHECK(!d.err && !strcmp(d.text, "maybe"));

	/* Asked again from within the answer to the first. */
	CHECK(prompt_asking(&p));
	CHECK(shows(&t, "second? "));
	type(&t, "no\n");
	CHECK_EQ(serve(&p, &d, 2), 0);
	CHECK(!d.err && !strcmp(d.text, "no"));
	term_close(&t);
}

static bool echoes(const struct term *t)
{
	struct termios tio;

	CHECK_EQ(tcgetattr(t->slave, &tio), 0);

	return tio.c_lflag & ECHO;
}

/* A hidden answer is not shown, and the terminal is as it was after. */
TEST(hidden)
{
	static const char *const typed[] = { "secret\n", EOT };
	const struct prompt_question q = { .text = "word: " };
	struct sigaction before, during, after;
	struct prompt p;
	struct term t;

	term_open(&t);
	sigaction(SIGTERM, NULL, &before);

	for (size_t i = 0; i < ARRAY_SIZE(typed); i++) {
		struct told d = { .p = &p };

		forget(&t);
		CHECK(echoes(&t));
		prompt_init(&p, t.name);
		CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);
		CHECK(!echoes(&t));
		sigaction(SIGTERM, NULL, &during);
		CHECK(during.sa_handler != before.sa_handler);
		CHECK(shows(&t, "word: "));
		type(&t, typed[i]);
		CHECK_EQ(serve(&p, &d, 1), 0);
		CHECK_EQ(d.err, i ? -ENODATA : 0);
		CHECK(i || !strcmp(d.text, "secret"));

		/* The line is ended for the one who typed. */
		CHECK(shows(&t, "\r\n"));
		CHECK(!strstr(t.shown, "secret"));
		CHECK(echoes(&t));

		/* Nothing of it is left behind. */
		CHECK(!memchr(p.line, 's', sizeof(p.line)));
		sigaction(SIGTERM, NULL, &after);
		CHECK(after.sa_handler == before.sa_handler);
	}

	term_close(&t);
}

/*
 * Whether the terminal ends lines for its reader and turns Enter's CR
 * into the end of one, or is raw.
 */
static bool cooked(const struct term *t)
{
	struct termios tio;

	CHECK_EQ(tcgetattr(t->slave, &tio), 0);

	return (tio.c_lflag & ICANON) && (tio.c_iflag & ICRNL);
}

/* In a session's raw mode a question can be answered, and it goes on. */
TEST(raw)
{
	const struct prompt_question shown = { .text = "well? ", .echo = true };
	const struct prompt_question hidden = { .text = "word: " };
	const struct prompt_question *const qs[] = { &shown, &hidden };
	struct termios tio;
	struct prompt p;
	struct term t;

	term_open(&t);
	prompt_init(&p, t.name);

	for (size_t i = 0; i < ARRAY_SIZE(qs); i++) {
		struct told d = { .p = &p };

		tty_enter_raw(t.slave);
		CHECK(!cooked(&t) && !echoes(&t));
		forget(&t);
		CHECK_EQ(prompt_ask(&p, qs[i], told, &d), 0);
		CHECK(tty_asking());
		CHECK(cooked(&t));
		CHECK_EQ(echoes(&t), qs[i]->echo);
		CHECK(shows(&t, qs[i]->text));
		type(&t, "yes\r");
		CHECK_EQ(serve(&p, &d, 1), 0);
		CHECK(!d.err && !strcmp(d.text, "yes"));
		CHECK(!tty_asking());
		CHECK(!cooked(&t) && !echoes(&t));
		tty_restore();
		CHECK(cooked(&t) && echoes(&t));

		/* Asked first: raw mode waits, and is told what was before. */
		d = (struct told){ .p = &p };
		CHECK_EQ(prompt_ask(&p, qs[i], told, &d), 0);
		tty_enter_raw(t.slave);
		CHECK(cooked(&t));
		CHECK_EQ(echoes(&t), qs[i]->echo);
		CHECK_EQ(tty_modes(t.slave, &tio), 0);
		CHECK(tio.c_lflag & ECHO);
		prompt_cancel(&p);
		CHECK_EQ(d.err, -ECANCELED);
		CHECK(!cooked(&t));
		tty_restore();
		CHECK(cooked(&t) && echoes(&t));

		/* A session that ends first leaves the question as it is. */
		tty_enter_raw(t.slave);
		CHECK_EQ(prompt_ask(&p, qs[i], told, &d), 0);
		CHECK_EQ(tty_modes(t.slave, &tio), 0);
		CHECK(tio.c_lflag & ECHO);
		tty_restore();
		CHECK_EQ(echoes(&t), qs[i]->echo);
		prompt_cancel(&p);
		CHECK(cooked(&t) && echoes(&t));
	}

	/* A question that cannot be asked leaves it raw. */
	prompt_init(&p, "/dev/null");
	tty_enter_raw(t.slave);
	CHECK_EQ(prompt_ask(&p, &shown, told, &(struct told){ .p = &p }),
		 -ENOTTY);
	CHECK(!cooked(&t) && !echoes(&t));
	tty_restore();
	CHECK(cooked(&t) && echoes(&t));
	term_close(&t);
}

/* How a job starts. */
enum job {
	JOB_FRONT,
	JOB_HALF,	/* stopped by itself with a part of a long line read */
	JOB_BACK,	/* in the background */
};

/*
 * Ask in raw mode, or not from the background, for a word, which is to
 * be "secret". The exit status is 0 if all went well.
 */
static void job(struct term *t, enum job how)
{
	const struct prompt_question q = { .text = "word: " };
	static char line[LONG_LINE + 1];
	struct told d = { 0 };
	struct pollfd pfd;
	struct prompt p;

	setpgid(0, 0);

	if (how != JOB_BACK)
		tcsetpgrp(t->slave, getpid());

	signal(SIGTTOU, SIG_DFL);
	alarm(TEST_S);

	if (how != JOB_BACK)
		tty_enter_raw(t->slave);

	prompt_init(&p, t->name);
	d.p = &p;
	CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);

	if (how == JOB_HALF) {
		memset(line, 'x', LONG_LINE - 1);
		line[LONG_LINE - 1] = '\n';
		type(t, line);
		pfd = prompt_pollfd(&p);
		CHECK_EQ(poll(&pfd, 1, WAIT_MS), 1);
		CHECK_EQ(prompt_process(&p, &pfd), 0);
		CHECK(p.len > 0);
		raise(SIGTSTP);
	}

	CHECK_EQ(serve(&p, &d, 1), 0);
	CHECK_EQ(d.err, 0);
	CHECK(!strcmp(d.text, "secret"));
	CHECK_EQ(cooked(t), how == JOB_BACK);
	tty_restore();
	_exit(test_failures ? EXIT_FAILURE : EXIT_SUCCESS);
}

static pid_t start_job(struct term *t, enum job how)
{
	pid_t pid;

	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid)
		job(t, how);

	return pid;
}

/* Whether @pid is stopped, by @sig, with the terminal as it was. */
static bool is_stopped(const struct term *t, pid_t pid, int sig)
{
	int status;

	return waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status) &&
	       WSTOPSIG(status) == sig && cooked(t) && echoes(t);
}

/* Go on with the job in the foreground, answer it, and see it end. */
static void answer_job(struct term *t, pid_t pid)
{
	int status;

	/* Asked anew, and hidden, before anything is taken. */
	forget(t);
	CHECK_EQ(tcsetpgrp(t->slave, pid), 0);
	CHECK_EQ(kill(pid, SIGCONT), 0);
	CHECK(shows(t, "word: "));
	CHECK(cooked(t) && !echoes(t));
	type(t, "secret\n");
	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	CHECK_EQ(tcsetpgrp(t->slave, getpid()), 0);
	CHECK(shows(t, "\r\n"));
	CHECK(!strstr(t->shown, "secret"));
	CHECK(cooked(t) && echoes(t));
}

/* What a shell does with the jobs that ask on its terminal. */
static void shell(struct term *t)
{
	int status;
	pid_t pid;

	setsid();
	CHECK_EQ(ioctl(t->slave, TIOCSCTTY, 0), 0);
	signal(SIGTTOU, SIG_IGN);
	alarm(TEST_S);

	/* Stopped with ^Z, half the word typed. */
	pid = start_job(t, JOB_FRONT);
	CHECK(shows(t, "word: "));
	CHECK(!echoes(t));
	type(t, "half" SUSP);
	CHECK(is_stopped(t, pid, SIGTSTP));

	/* In the background it stops at once, and leaves the terminal be. */
	CHECK_EQ(tcsetpgrp(t->slave, getpid()), 0);
	CHECK_EQ(kill(pid, SIGCONT), 0);
	CHECK(is_stopped(t, pid, SIGTTOU));
	answer_job(t, pid);

	/* What was read of the answer before the stop is no part of it. */
	forget(t);
	pid = start_job(t, JOB_HALF);
	CHECK(is_stopped(t, pid, SIGTSTP));
	answer_job(t, pid);

	/* From the background it cannot ask until it is in front. */
	forget(t);
	pid = start_job(t, JOB_BACK);
	CHECK(is_stopped(t, pid, SIGTTOU));
	answer_job(t, pid);

	/* Ended while stopped in the background: it dies, not stops. */
	forget(t);
	pid = start_job(t, JOB_FRONT);
	CHECK(shows(t, "word: "));
	type(t, SUSP);
	CHECK(is_stopped(t, pid, SIGTSTP));
	CHECK_EQ(tcsetpgrp(t->slave, getpid()), 0);
	CHECK_EQ(kill(pid, SIGTERM), 0);
	CHECK_EQ(kill(pid, SIGCONT), 0);
	CHECK_EQ(waitpid(pid, &status, WUNTRACED), pid);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
	CHECK(cooked(t) && echoes(t));
	_exit(test_failures ? EXIT_FAILURE : EXIT_SUCCESS);
}

/*
 * Stopped while it asks for something hidden, a job leaves the shell a
 * terminal that shows what is typed; and it hides it again after.
 */
TEST(job_control)
{
	struct term t;
	int status;
	pid_t pid;

	term_open(&t);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid)
		shell(&t);

	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	term_close(&t);
}

/*
 * A signal that ends us while the echo is off turns it on again, also in
 * a session's raw mode if @raw.
 */
static void kill_one(bool raw)
{
	const struct prompt_question q = { .text = "word: " };
	struct term t;
	int status;
	pid_t pid;

	term_open(&t);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		struct told d = { 0 };
		struct prompt p;

		if (raw)
			tty_enter_raw(t.slave);

		prompt_init(&p, t.name);
		d.p = &p;

		if (prompt_ask(&p, &q, told, &d) || echoes(&t))
			_exit(EXIT_FAILURE);

		raise(SIGTERM);
		_exit(EXIT_FAILURE);
	}

	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
	CHECK(cooked(&t) && echoes(&t));
	term_close(&t);
}

TEST(killed)
{
	kill_one(false);
	kill_one(true);
}

TEST(errors)
{
	const struct prompt_question q = { .text = "well? ", .echo = true };
	const struct prompt_question hidden = { .text = "word: " };
	static char text[PROMPT_TEXT_MAX + 1];
	const struct prompt_question long_q = { .text = text, .echo = true };
	struct prompt p, other;
	struct told d = { 0 };
	struct term t;

	/* Nowhere to ask: the asker is told at once, not later. */
	prompt_init(&p, NULL);
	d.p = &p;
	CHECK_EQ(prompt_ask(&p, &q, told, &d), -ENXIO);
	prompt_init(&p, "/nonexistent/tty");
	CHECK_EQ(prompt_ask(&p, &q, told, &d), -ENXIO);

	/* No terminal, though it is there. */
	prompt_init(&p, "/dev/null");
	CHECK_EQ(prompt_ask(&p, &q, told, &d), -ENOTTY);
	CHECK(!prompt_asking(&p) && !tty_asking());
	CHECK_EQ(prompt_ask(&p, &hidden, told, &d), -ENOTTY);
	CHECK(!prompt_asking(&p) && !tty_asking());

	term_open(&t);
	prompt_init(&p, t.name);
	memset(text, 'q', PROMPT_TEXT_MAX);
	CHECK_EQ(prompt_ask(&p, &long_q, told, &d), -EMSGSIZE);
	CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);
	CHECK_EQ(prompt_ask(&p, &q, told, &d), -EBUSY);

	/* There is one terminal: another connection cannot ask either. */
	prompt_init(&other, t.name);
	CHECK_EQ(prompt_ask(&other, &q, told, &d), -EBUSY);
	CHECK(!prompt_asking(&other) && prompt_asking(&p));
	CHECK_EQ(d.calls, 0);

	/* Taken back: the asker hears of it, once. */
	prompt_cancel(&p);
	CHECK(d.calls == 1 && d.err == -ECANCELED);
	CHECK(!prompt_asking(&p));
	prompt_cancel(&p);
	CHECK_EQ(d.calls, 1);

	/* What the asker returns ends the wait. */
	d.ret = -EPERM;
	CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);
	CHECK(shows(&t, "well? "));
	type(&t, "x\n");
	CHECK_EQ(serve(&p, &d, 2), -EPERM);

	/* The question can no longer be shown: the terminal has gone. */
	d.ret = 0;
	CHECK_EQ(tcflow(t.slave, TCOOFF), 0);
	CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);
	close(t.master);
	CHECK_EQ(serve(&p, &d, 3), 0);
	CHECK_EQ(d.err, -EIO);
	CHECK(!prompt_asking(&p) && !tty_asking());
	close(t.slave);
}

/*
 * A terminal that is stopped, as by ^S, stops no one else: the question
 * is shown once it goes on, and what was typed at the still screen is no
 * answer to it.
 */
TEST(stopped)
{
	const struct prompt_question q = { .text = "well? ", .echo = true };
	struct told d = { 0 };
	struct pollfd pfd;
	struct prompt p;
	struct term t;

	term_open(&t);
	CHECK_EQ(tcflow(t.slave, TCOOFF), 0);
	prompt_init(&p, t.name);
	d.p = &p;
	CHECK_EQ(prompt_ask(&p, &q, told, &d), 0);
	CHECK(prompt_asking(&p));
	type(&t, "yes\n");
	pfd = prompt_pollfd(&p);
	CHECK_EQ(pfd.events, POLLOUT);
	CHECK_EQ(poll(&pfd, 1, 100), 0);
	CHECK_EQ(prompt_process(&p, &pfd), 0);
	CHECK_EQ(d.calls, 0);
	CHECK_EQ(tcflow(t.slave, TCOON), 0);
	pfd = prompt_pollfd(&p);
	CHECK_EQ(poll(&pfd, 1, WAIT_MS), 1);
	CHECK_EQ(prompt_process(&p, &pfd), 0);
	CHECK(shows(&t, "well? "));
	pfd = prompt_pollfd(&p);
	CHECK_EQ(pfd.events, POLLIN);
	CHECK_EQ(poll(&pfd, 1, 100), 0);
	type(&t, "no\n");
	CHECK_EQ(serve(&p, &d, 1), 0);
	CHECK(!d.err && !strcmp(d.text, "no"));
	term_close(&t);
}

TEST(lines)
{
	static char text[PROMPT_TEXT_MAX], line[2048];
	size_t n;

	CHECK_EQ(prompt_line(text, sizeof(text), "one %s", "two"), 0);

	/* Nothing from a file can move the cursor or make a line. */
	CHECK_EQ(prompt_line(text, sizeof(text), "%s",
			     "a\x1b[2Jb\nc\r\\d\x7f\x80\xff~ x"), 0);
	CHECK(!strcmp(text, "one two\n"
		      "a\\x1b[2Jb\\x0ac\\x0d\\x5cd\\x7f\\x80\\xff~ x\n"));

	/* Cut at 1023 bytes, each shown in full. */
	memset(line, 'a', sizeof(line) - 1);
	text[0] = '\0';
	CHECK_EQ(prompt_line(text, sizeof(text), "%s", line), 0);
	CHECK_EQ(strlen(text), 1024);
	memset(line, '\x01', sizeof(line) - 1);
	text[0] = '\0';
	CHECK_EQ(prompt_line(text, sizeof(text), "%s", line), 0);
	n = strlen(text);
	CHECK_EQ(n, 4 * 1023 + 1);
	CHECK_EQ(text[n - 1], '\n');

	/* What does not fit, by its NUL too, changes nothing. */
	strcpy(text, "x\n");
	CHECK_EQ(prompt_line(text, 5, "ab"), -ENOSPC);
	CHECK(!strcmp(text, "x\n"));
	CHECK_EQ(prompt_line(text, 6, "ab"), 0);
	CHECK(!strcmp(text, "x\nab\n"));
}

int main(void)
{
	signal(SIGPIPE, SIG_IGN);
	RUN(host_key);
	RUN(answers);
	RUN(typed_ahead);
	RUN(hidden);
	RUN(raw);
	RUN(job_control);
	RUN(killed);
	RUN(errors);
	RUN(stopped);
	RUN(lines);

	return test_result();
}
