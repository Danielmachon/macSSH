// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The macssh program against Dropbear's server, run as dropbear -i
 * through ProxyCommand. Dropbear 2026.95 has mlkem768x25519-sha256 and
 * strict key exchange but no ML-DSA host key, so macssh must refuse it
 * by policy, naming the host keys it offers, and write nothing.
 *
 * usage: interop_dropbear DIR, the directory tests/ext/dropbear.sh
 * built in.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../unit/test.h"

#define DROPBEAR	"dropbear-2026.95"
#define HOST		"interop-dropbear"
#define PATH_SIZE	4352
#define CMD_SIZE	(16 * PATH_SIZE)
#define OUT_MAX		65536
#define WAIT_MS		10000
#define POLL_MS		100
/* macssh's exit status for a refusal by policy. */
#define EXIT_REFUSED	1
/* What Dropbear logs when it finds no host key in common. */
#define DROPBEAR_NO_KEY	"No matching algo hostkey"

static const char *dir;
static char macssh_path[PATH_SIZE], run_dir[PATH_SIZE];
static char known[2 * PATH_SIZE];

/* What a run printed, and how it ended. */
struct result {
	int status;	/* the exit status, or -1 */
	char out[OUT_MAX], err[OUT_MAX];
};

static void read_file(const char *path, char *out, size_t size)
{
	FILE *f = fopen(path, "r");
	size_t n = 0;

	if (f) {
		n = fread(out, 1, size - 1, f);
		fclose(f);
	}

	out[n] = '\0';
}

/*
 * Run macssh as "macssh -F none ... @args HOST @command" against
 * dropbear -i with the host keys in @keys (dropbear's -r options), its
 * log in @log.
 */
static void run(struct result *res, const char *keys, const char *args,
		const char *command, const char *log)
{
	char cmd[CMD_SIZE], out[2 * PATH_SIZE], err[2 * PATH_SIZE];
	int status;

	snprintf(out, sizeof(out), "%s/dropbear.out", run_dir);
	snprintf(err, sizeof(err), "%s/dropbear.err", run_dir);
	unlink(log);
	snprintf(cmd, sizeof(cmd),
		 "HOME=%s/home %s -F none -o 'GlobalKnownHostsFile none' "
		 "-o 'UserKnownHostsFile %s' "
		 "-o 'ProxyCommand %s/" DROPBEAR "/dropbear -i %s 2>%s' "
		 "%s " HOST " %s </dev/null >%s 2>%s",
		 run_dir, macssh_path, known, dir, keys, log, args, command,
		 out, err);
	status = system(cmd);
	res->status = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	read_file(out, res->out, sizeof(res->out));
	read_file(err, res->err, sizeof(res->err));
}

static void has(const char *text, const char *what)
{
	if (!strstr(text, what))
		fprintf(stderr, "wanted \"%s\" in: %s\n", what, text);

	CHECK(strstr(text, what));
}

/* Whether @log comes to hold @what within WAIT_MS. */
static void log_shows(const char *log, const char *what)
{
	struct timespec pause = { 0, POLL_MS * 1000000L };
	static char text[OUT_MAX];
	int waited;

	for (waited = 0; waited < WAIT_MS; waited += POLL_MS) {
		read_file(log, text, sizeof(text));

		if (strstr(text, what))
			break;

		nanosleep(&pause, NULL);
	}

	has(text, what);
}

/* Refused, naming what Dropbear offers, which agrees there is no match. */
static void check_refused(const struct result *r, const char *offers,
			  const char *log)
{
	CHECK_EQ(r->status, EXIT_REFUSED);
	has(r->err, HOST " has no post-quantum host key");
	has(r->err, offers);
	CHECK(!r->out[0]);
	CHECK(access(known, F_OK));
	log_shows(log, DROPBEAR_NO_KEY);
}

TEST(ed25519)
{
	char keys[2 * PATH_SIZE], log[2 * PATH_SIZE];
	struct result r;

	snprintf(keys, sizeof(keys), "-r %s/keys/dropbear_ed25519", dir);
	snprintf(log, sizeof(log), "%s/dropbear-ed25519.log", run_dir);
	run(&r, keys, "--probe", "", log);
	check_refused(&r, HOST " offers host keys: ssh-ed25519\n", log);
}

/* The key dropbearkey makes when given no type: ECDSA P-384. */
TEST(default_key)
{
	char keys[2 * PATH_SIZE], log[2 * PATH_SIZE];
	struct result r;

	snprintf(keys, sizeof(keys), "-r %s/keys/dropbear_ecdsa", dir);
	snprintf(log, sizeof(log), "%s/dropbear-ecdsa.log", run_dir);
	run(&r, keys, "--probe", "", log);
	check_refused(&r, HOST " offers host keys: ecdsa-sha2-nistp384\n",
		      log);
}

/* Both keys, and a session asked for, with first contact allowed. */
TEST(session)
{
	char keys[4 * PATH_SIZE], log[2 * PATH_SIZE];
	struct result r;

	snprintf(keys, sizeof(keys),
		 "-r %s/keys/dropbear_ed25519 -r %s/keys/dropbear_ecdsa", dir,
		 dir);
	snprintf(log, sizeof(log), "%s/dropbear-session.log", run_dir);
	run(&r, keys, "-o 'StrictHostKeyChecking accept-new'", "true", log);
	check_refused(&r, HOST " offers host keys: ", log);
	has(r.err, "ssh-ed25519");
	has(r.err, "ecdsa-sha2-nistp384");
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');
	char path[2 * PATH_SIZE];

	if (argc != 2) {
		fputs("usage: interop_dropbear DIR\n", stderr);
		return EXIT_FAILURE;
	}

	dir = argv[1];

	/* macssh is built in .. from here. */
	snprintf(macssh_path, sizeof(macssh_path), "%.*s../macssh",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	mkdir(run_dir, 0700);
	snprintf(path, sizeof(path), "%s/home", run_dir);
	mkdir(path, 0700);
	snprintf(known, sizeof(known), "%s/dropbear_known_hosts", run_dir);
	unlink(known);

	RUN(ed25519);
	RUN(default_key);
	RUN(session);

	return test_result();
}
