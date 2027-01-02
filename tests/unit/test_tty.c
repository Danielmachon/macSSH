// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <poll.h>
#include <pty.h>
#include <unistd.h>

#include "test.h"
#include "client/tty.h"
#include "util/log.h"

/* How long what was written may take to come, on a busy machine. */
#define COMES_MS	5000

/* Log "x" and show "y" with stderr at @fd. */
static void log_to(int fd)
{
	int saved = dup(STDERR_FILENO), err;

	CHECK(saved >= 0);
	CHECK(dup2(fd, STDERR_FILENO) >= 0);
	errno = EDOM;
	log_info("x");
	log_show("y", 1);
	err = errno;
	CHECK(dup2(saved, STDERR_FILENO) >= 0);
	CHECK_EQ(err, EDOM);
	close(saved);
}

/* What comes from @fd next is @want, maybe in parts. */
static void comes(int fd, const char *want)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	size_t n = 0, len = strlen(want);
	char got[BUFSIZ];
	ssize_t part;

	while (n < len) {
		part = poll(&p, 1, COMES_MS) > 0 ?
		       read(fd, got + n, len - n) : 0;
		CHECK(part > 0);

		if (part <= 0)
			return;

		n += part;
	}

	CHECK_MEM(got, want, len);
}

/* A message's line ends where the next begins, in raw mode too. */
TEST(log_line_end)
{
	int master, slave, fds[2];

	CHECK_EQ(openpty(&master, &slave, NULL, NULL, NULL), 0);
	CHECK_EQ(pipe(fds), 0);

	/* The driver's CR. */
	log_to(slave);
	comes(master, "macssh: x\r\nmacssh: y\r\n");

	/* Ours; but none for what is no terminal. */
	tty_enter_raw(slave);
	log_to(slave);
	comes(master, "macssh: x\r\nmacssh: y\r\n");
	log_to(fds[1]);
	comes(fds[0], "macssh: x\nmacssh: y\n");

	/* The driver's again, and not two. */
	tty_restore();
	log_to(slave);
	comes(master, "macssh: x\r\nmacssh: y\r\n");

	/* Raw mode that could not be had. */
	tty_enter_raw(fds[0]);
	log_to(slave);
	comes(master, "macssh: x\r\nmacssh: y\r\n");
	close(master);
	close(slave);
	close(fds[0]);
	close(fds[1]);
}

int main(void)
{
	RUN(log_line_end);

	return test_result();
}
