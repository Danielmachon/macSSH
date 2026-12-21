// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The macssh command line, run as a program against the scripted peer
 * through ProxyCommand, with HOME in a temporary directory and no
 * terminal.
 */

#define _GNU_SOURCE	/* memmem() */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "../lib/userkey.h"
#include "client/hostkey.h"
#include "client/knownhosts.h"
#include "core/kex.h"
#include "core/packet.h"
#include "crypto/crypto.h"
#include "util/buf.h"
#include "util/mem.h"

/* The peer's fixed host key: 32 bytes of ML-DSA seed, 32 of Ed25519. */
#define SEED_HEX	"000102030405060708090a0b0c0d0e0f" \
			"101112131415161718191a1b1c1d1e1f" \
			"202122232425262728292a2b2c2d2e2f" \
			"303132333435363738393a3b3c3d3e3f"
#define KEXED		"version\nexpect-version\nhostkey " SEED_HEX \
			"\nkex\nexpect 1\n"
#define NO_STRICT	"version\nexpect-version\nkex no-strict\nsleep 2000\n"
/* Any login is taken, and a command, if STARTED follows. */
#define RUNS		"version\nexpect-version\nhostkey " SEED_HEX \
			"\nkex\n" \
			"expect 5\npacket 06 0000000c " \
			"7373682d7573657261757468\n" \
			"expect 50\npacket 34\n" \
			"expect 90\n" \
			"packet 5b 00000000 00000005 00001000 00001000\n" \
			"expect 98\n"
#define STARTED		"packet 63 00000000\n"
/* It ends with 3 after our EOF. */
#define COMMAND		RUNS STARTED \
			"packet 5e 00000000 00000003 6f7574\n" \
			"expect 96\n" \
			"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000003\n" \
			"packet 60 00000000\npacket 61 00000000\n" \
			"expect 97\n"
#define COMMAND_STATUS	3
/* It says "out" and "err" and has ended, with @status, before we write. */
#define ENDS(status)	RUNS "together 6\n" STARTED \
			"packet 5e 00000000 00000003 6f7574\n" \
			"packet 5f 00000000 00000001 00000003 657272\n" \
			"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 000000" status "\n" \
			"packet 60 00000000\npacket 61 00000000\n" \
			"expect 1\n"
/*
 * It goes on after we said that no one reads it, and ends with 0. Its
 * first output comes as it starts, before we can tell the end of stdin.
 */
#define ENDS_AFTER	RUNS "together 2\n" STARTED \
			"packet 5e 00000000 00000003 6f7574\n" \
			"expect 97\n" \
			"packet 5e 00000000 00000003 6f7574\n" \
			"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000000\n" \
			"packet 60 00000000\npacket 61 00000000\n" \
			"expect 1\n"
/* It has ended with 0 and its output is whole, and the connection is lost. */
#define ENDS_LOST	RUNS "together 4\n" STARTED \
			"packet 5e 00000000 00000003 6f7574\n" \
			"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000000\n" \
			"packet 60 00000000\n"
#define SIG_FLIP	"version\nexpect-version\nkex sig-flip\nsleep 2000\n"

/* What -Q answers. */
#define QUERY_KEX	"mlkem768x25519-sha256\n"
#define QUERY_CIPHERS	"aes256-gcm@openssh.com\n" \
			"chacha20-poly1305@openssh.com\n"
#define QUERY_KEYS	"ssh-mldsa44-ed25519\n"
#define QUERY_HELP	"cipher\ncipher-auth\ncompression\nkex\nkey\n" \
			"key-cert\nkey-plain\nkey-sig\nmac\n" \
			"protocol-version\nsig\n"

#define ARGS_MAX	32
#define PATH_SIZE	(TEST_DIR_MAX + 64)
#define OUT_MAX		16384

static char macssh_path[4096], peer_path[4096];
static char dir[TEST_DIR_MAX], known[PATH_SIZE], xdg[PATH_SIZE];
static char proxy[8192], proxy_no_strict[8192], proxy_closes[8192];
static char proxy_sig_flip[8192], proxy_user[8192], proxy_utf8[8192];
static char proxy_full[8192], proxy_ends[2][8192], proxy_ends_after[8192];
static char proxy_ends_lost[8192];
static uint8_t pub[CRYPTO_SIG_PUB_LEN];
static char fp[HOSTKEY_FP_SIZE];

/* XDG_CONFIG_HOME for the next runs, or NULL. */
static const char *xdg_env;
/* LC_ALL for the run, if any. */
static const char *locale_env;
/* Run without HOME, or with this one. */
static bool no_home;
static const char *home_env;
/*
 * The stdout of the next runs: a file that is read back, or one that
 * cannot be written: on a full disk, a terminal that is gone, or a pipe
 * whose reader has left. And stderr as on a full disk.
 */
static enum { OUT_FILE, OUT_FULL, OUT_NO_TTY, OUT_NO_READER, OUTS } out_kind;
static bool full_stderr;

/*
 * The stdin of the next runs: as it is here, or one that cannot be read:
 * a file that gives EIO, as of a bad disk, one that is open for writing
 * only, or a terminal, for nohup, which makes it the latter, or for a
 * program left in the background.
 */
static enum {
	IN_OURS, IN_BAD_FILE, IN_WRITE_ONLY, IN_NOHUP, IN_BACKGROUND, INS
} in_kind;
static int bad_file;
/* A server that runs COMMAND, for these runs, and one hung up on first. */
static char proxy_command[8192], proxy_hup[8192];

struct result {
	int status;	/* the exit status, or -1 */
	char out[OUT_MAX], err[OUT_MAX];
};

static void slurp(FILE *f, char *out)
{
	size_t n;

	rewind(f);
	n = fread(out, 1, OUT_MAX - 1, f);
	out[n] = '\0';
	fclose(f);
}

/*
 * Go on in the background of the terminal at @fd, in a group of processes
 * that no shell waits for: our session's leader, which stays, is not a
 * parent of any of them. It ends with the status of the process that goes
 * on.
 */
static void go_to_background(int fd)
{
	uint8_t status = EXIT_FAILURE;
	int ends[2], st;
	pid_t pid;

	if (ioctl(fd, TIOCSCTTY, 0) || pipe(ends))
		_exit(EXIT_FAILURE);

	if (fork()) {
		close(ends[1]);
		_exit(read(ends[0], &status, 1) == 1 ? status : EXIT_FAILURE);
	}

	/* The parent of the group ends first. */
	pid = getpid();

	if (fork())
		_exit(EXIT_SUCCESS);

	setpgid(0, 0);

	while (getppid() == pid)
		usleep(1000);

	pid = fork();

	if (!pid)
		return;

	if (pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st))
		status = WEXITSTATUS(st);

	_exit(write(ends[1], &status, 1) != 1);
}

/* Set up the stdin that is asked for, in a process of its own. */
static void set_stdin(void)
{
	int fd, master;

	if (in_kind == IN_OURS)
		return;

	if (in_kind == IN_BAD_FILE)
		fd = bad_file;
	else if (in_kind == IN_WRITE_ONLY)
		fd = open("/dev/null", O_WRONLY);
	else if (openpty(&master, &fd, NULL, NULL, NULL) ||
		 write(master, "typed\n", 6) != 6)
		_exit(EXIT_FAILURE);

	dup2(fd, STDIN_FILENO);

	if (in_kind == IN_BACKGROUND)
		go_to_background(fd);
}

/* Set up the stdout that is asked for, where @file is the one read back. */
static void set_stdout(int file)
{
	int fd = file, ends[2];

	if (out_kind == OUT_FULL) {
		fd = open("/dev/full", O_WRONLY);
	} else if (out_kind == OUT_NO_TTY) {
		if (openpty(&ends[0], &fd, NULL, NULL, NULL))
			_exit(EXIT_FAILURE);

		close(ends[0]);
	} else if (out_kind == OUT_NO_READER) {
		if (pipe(ends))
			_exit(EXIT_FAILURE);

		close(ends[0]);
		fd = ends[1];
	}

	dup2(fd, STDOUT_FILENO);
}

/* Run macssh with @args, in a session of its own: no terminal. */
static void run(struct result *res, const char *const *args)
{
	char home[PATH_SIZE], xdg_var[2 * PATH_SIZE], locale_var[PATH_SIZE];
	FILE *out = tmpfile(), *err = tmpfile();
	char *argv[ARGS_MAX], *envp[5];
	int n = 0, e = 0, status;
	pid_t pid;

	CHECK(out && err);

	if (in_kind == IN_NOHUP) {
		argv[n++] = "/bin/sh";
		argv[n++] = "-c";
		argv[n++] = "exec nohup \"$0\" \"$@\"";
	}

	argv[n++] = macssh_path;

	/* Whatever this machine has there is not the test's. */
	argv[n++] = "-o";
	argv[n++] = "GlobalKnownHostsFile none";

	for (; *args && n + 1 < ARGS_MAX; args++)
		argv[n++] = (char *)*args;

	argv[n] = NULL;
	snprintf(home, sizeof(home), "HOME=%s", home_env ? home_env : dir);

	if (!no_home)
		envp[e++] = home;

	envp[e++] = "PATH=/usr/bin:/bin";

	if (xdg_env) {
		snprintf(xdg_var, sizeof(xdg_var), "XDG_CONFIG_HOME=%s",
			 xdg_env);
		envp[e++] = xdg_var;
	}

	if (locale_env) {
		snprintf(locale_var, sizeof(locale_var), "LC_ALL=%s",
			 locale_env);
		envp[e++] = locale_var;
	}

	envp[e] = NULL;
	fflush(stderr);
	pid = test_fork();

	if (!pid) {
		setsid();

		/* Ignored, if the tests themselves run under nohup. */
		signal(SIGHUP, SIG_DFL);
		set_stdout(fileno(out));
		dup2(full_stderr ? open("/dev/full", O_WRONLY) : fileno(err),
		     STDERR_FILENO);
		set_stdin();
		execve(argv[0], argv, envp);
		_exit(EXIT_FAILURE);
	}

	res->status = -1;

	if (waitpid(pid, &status, 0) == pid && WIFEXITED(status))
		res->status = WEXITSTATUS(status);

	slurp(out, res->out);
	slurp(err, res->err);
}

#define MACSSH(res, ...) \
	run(res, (const char *const[]){ __VA_ARGS__, NULL })

static void has(const char *text, const char *what)
{
	if (!strstr(text, what))
		fprintf(stderr, "wanted \"%s\" in: %s\n", what, text);

	CHECK(strstr(text, what));
}

static void put_file(const char *path, const char *text)
{
	FILE *f;

	unlink(path);

	if (!text)
		return;

	f = fopen(path, "w");
	CHECK(f);

	if (!f)
		return;

	fputs(text, f);
	fclose(f);
	CHECK_EQ(chmod(path, 0600), 0);
}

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

/* The known_hosts line for @name with the peer's key, and a newline. */
static const char *line_for(const char *name)
{
	static char line[KH_ENTRY_MAX + 1];

	CHECK_EQ(kh_entry(line, name, pub, false), 0);
	strcat(line, "\n");

	return line;
}

TEST(usage)
{
	static const char *const bad[][4] = {
		{ "-x", "h" },
		{ "@h" },
		{ "u@" },
		{ "-l" },
		{ "-p", "0", "h" },
		{ "-p", "65536", "h" },
		{ "-p", "22x", "h" },
		{ "-p", " 22", "h" },
		{ "-p", "+22", "h" },
		{ "-p", "", "h" },
		{ "--probe", "h", "ls" },
		{ "h", "-x" },
		{ "ssh://h" },
	};
	struct result r;

	run(&r, (const char *const[]){ NULL });
	CHECK_EQ(r.status, 255);
	has(r.err, "usage: macssh [-GqtTv]");

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		run(&r, bad[i]);
		CHECK_EQ(r.status, 255);
		has(r.err, "usage: macssh");
		CHECK(!r.out[0]);
	}

	MACSSH(&r, "-p", "0", "h");
	has(r.err, "bad port '0'");
	MACSSH(&r, "--probe", "h", "ls");
	has(r.err, "--probe runs no command");

	/* getopt's messages, with our prefix. */
	MACSSH(&r, "-qx", "h");
	has(r.err, "macssh: error: unknown option -x\n");
	CHECK(!strstr(r.err, "invalid option"));
	MACSSH(&r, "--nope", "h");
	has(r.err, "macssh: error: unknown option --nope\n");
	CHECK(!strstr(r.err, "unrecognized option"));

	/* Not the last of its group, and after a long one. */
	MACSSH(&r, "--probe", "-xq", "h");
	has(r.err, "macssh: error: unknown option -x\n");

	/* A byte that is not ASCII, named as log messages escape it. */
	MACSSH(&r, "-q", "-\xc3\xa9", "h");
	has(r.err, "macssh: error: unknown option -\\xc3\n");
	MACSSH(&r, "--probe=x", "h");
	has(r.err, "macssh: error: unknown option --probe=x\n");
	MACSSH(&r, "--help=1");
	CHECK_EQ(r.status, 255);
	has(r.err, "macssh: error: unknown option --help=1\n");
	MACSSH(&r, "h", "-l");
	has(r.err, "macssh: error: option -l needs an argument\n");
	CHECK(!strstr(r.err, "requires an argument"));
	MACSSH(&r, "ssh://u@h:2222");
	CHECK_EQ(r.status, 255);
	has(r.err, "ssh:// URIs are not taken");

	MACSSH(&r, "-h");
	CHECK_EQ(r.status, 0);
	has(r.out, "usage: macssh");
	MACSSH(&r, "-V");
	CHECK_EQ(r.status, 0);
	has(r.out, "macssh " MACSSH_VERSION "\n");
}

/* -G prints the configuration, and connects nowhere. */
TEST(dump)
{
	char path[2 * PATH_SIZE];
	struct result r;

	/* As git's probe runs it: with -G [-p port] [-o ...] host. */
	MACSSH(&r, "-F", "none", "-G", "-p", "2200", "-o",
	       "SendEnv=GIT_PROTOCOL", "-o", "ProxyCommand=false", "u@h");
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "host h\nuser u\nhostname h\nport 2200\n",
		       strlen("host h\nuser u\nhostname h\nport 2200\n")));
	has(r.out, "\nsendenv GIT_PROTOCOL\n");
	has(r.out, "\nproxycommand false\n");
	has(r.out, "\nkexalgorithms mlkem768x25519-sha256\n");
	CHECK(!r.err[0]);

	/* As it is written, not as it is run. */
	MACSSH(&r, "-F", "none", "-G", "-o", "ProxyCommand nc %h %p", "h");
	CHECK_EQ(r.status, 0);
	has(r.out, "\nproxycommand nc %h %p\n");
	has(r.out, "\nidentityfile ~/.ssh/id_mldsa44_ed25519\n");
	CHECK(!strstr(r.out, "identityagent"));

	/* Options after the host, -t and -v, as the command line set them. */
	MACSSH(&r, "-F", "none", "h", "-G", "-tt", "-v");
	CHECK_EQ(r.status, 0);
	has(r.out, "\nrequesttty force\n");
	has(r.out, "\nloglevel DEBUG\n");

	/* The file, and its mistakes. */
	snprintf(path, sizeof(path), "%s/dump.cfg", dir);
	put_file(path, "Host h\nHostName real.%h\n");
	MACSSH(&r, "-F", path, "-G", "h");
	CHECK_EQ(r.status, 0);
	has(r.out, "\nhostname real.h\n");
	put_file(path, "Bogus 1\n");
	MACSSH(&r, "-F", path, "-G", "h");
	CHECK_EQ(r.status, 255);
	has(r.err, "unknown keyword Bogus");
	CHECK(!r.out[0]);
	MACSSH(&r, "-G");
	CHECK_EQ(r.status, 255);
	has(r.err, "usage: macssh");
	out_kind = OUT_FULL;
	MACSSH(&r, "-F", "none", "-G", "h");
	out_kind = OUT_FILE;
	CHECK_EQ(r.status, 255);
	has(r.err, "cannot print the configuration");
	unlink(path);
}

/* Whether @names, one a line, are a list in the KEXINIT we send. */
static bool sent(const char *names)
{
	char list[PATH_SIZE];
	struct buf msg, want;
	bool found;

	snprintf(list, sizeof(list), "%.*s", (int)strlen(names) - 1, names);

	for (char *p = list; *p; p++)
		if (*p == '\n')
			*p = ',';

	buf_init(&msg, PACKET_LEN_MAX);
	buf_init(&want, sizeof(list) + BUF_U32_LEN);
	CHECK_EQ(kex_put_kexinit(&msg, false, false), 0);
	CHECK_EQ(buf_put_cstring(&want, list), 0);
	found = memmem(msg.data, msg.len, want.data, want.len);
	buf_free(&want);
	buf_free(&msg);

	return found;
}

/* -Q: what macSSH offers, a name a line. */
TEST(query)
{
	static const struct {
		const char *query, *answer;
	} cases[] = {
		{ "kex", QUERY_KEX },
		{ "KEXALGORITHMS", QUERY_KEX },
		{ "cipher", QUERY_CIPHERS },
		{ "cipher-auth", QUERY_CIPHERS },
		{ "Ciphers", QUERY_CIPHERS },
		{ "key", QUERY_KEYS },
		{ "key-plain", QUERY_KEYS },
		{ "key-sig", QUERY_KEYS },
		{ "sig", QUERY_KEYS },
		{ "HostKeyAlgorithms", QUERY_KEYS },
		{ "HostbasedAcceptedAlgorithms", QUERY_KEYS },
		{ "HostbasedAcceptedKeyTypes", QUERY_KEYS },
		{ "HostbasedKeyTypes", QUERY_KEYS },
		{ "PubkeyAcceptedAlgorithms", QUERY_KEYS },
		{ "pubkeyacceptedkeytypes", QUERY_KEYS },
		{ "hostkeyalgorithms", QUERY_KEYS },
		{ "key-cert", "" },
		{ "key-ca-sign", "" },
		{ "CASignatureAlgorithms", "" },
		{ "mac", "" },
		{ "MACs", "" },
		{ "macs", "" },
		{ "compression", "none\n" },
		{ "protocol-version", "2\n" },
	};
	struct result r;

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		MACSSH(&r, "-Q", cases[i].query);
		CHECK_EQ(r.status, 0);

		if (strcmp(r.out, cases[i].answer))
			fprintf(stderr, "-Q %s: %s\n", cases[i].query, r.out);

		CHECK(!strcmp(r.out, cases[i].answer));
	}

	CHECK(sent(QUERY_KEX));
	CHECK(sent(QUERY_CIPHERS));
	CHECK(sent(QUERY_KEYS));

	/* Each line of the help is a query, only as it is written. */
	MACSSH(&r, "-Q", "help");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, QUERY_HELP));

	for (char *p = r.out, *end; (end = strchr(p, '\n')); p = end + 1) {
		struct result q;

		*end = '\0';
		MACSSH(&q, "-Q", p);
		CHECK_EQ(q.status, 0);

		for (char *c = p; *c; c++)
			*c = toupper(*c);

		MACSSH(&q, "-Q", p);
		CHECK_EQ(q.status, 255);
	}

	/* The first one is answered, and nothing after it is read. */
	MACSSH(&r, "-Q", "kex", "-Q", "bogus", "-p", "0", "-V", "-?");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, QUERY_KEX));
	MACSSH(&r, "--probe", "testhost", "-Q", "kex", "-p", "0");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, QUERY_KEX));

	MACSSH(&r, "-Q", "KEX");
	CHECK_EQ(r.status, 255);
	has(r.err, "unsupported query \"KEX\"");
	MACSSH(&r, "-Q");
	CHECK_EQ(r.status, 255);
	out_kind = OUT_FULL;
	MACSSH(&r, "-Q", "kex");
	out_kind = OUT_FILE;
	CHECK_EQ(r.status, 255);
	has(r.err, "cannot write the answer: No space left on device");
}

TEST(config_errors)
{
	char path[2 * PATH_SIZE], text[3 * PATH_SIZE];
	struct result r;

	MACSSH(&r, "-F", "none", "-o", "Ciphers aes128-ctr", "h");
	CHECK_EQ(r.status, 255);
	has(r.err, "-o Ciphers aes128-ctr: ");
	MACSSH(&r, "-F", "none", "-o", "NoSuchKeyword x", "h");
	CHECK_EQ(r.status, 255);
	has(r.err, "-o NoSuchKeyword x: ");

	/* -F must exist; none and the default need not. */
	snprintf(path, sizeof(path), "%s/missing", dir);
	MACSSH(&r, "-F", path, "h");
	CHECK_EQ(r.status, 255);
	has(r.err, path);
	has(r.err, "cannot open");

	/* The default file, then $XDG_CONFIG_HOME's, unless -F none. */
	snprintf(path, sizeof(path), "%s/.config/macssh/config", dir);
	put_file(path, "Bogus 1\n");
	MACSSH(&r, "-o", proxy_closes, "h");
	CHECK_EQ(r.status, 255);
	snprintf(text, sizeof(text), "%s:1: ", path);
	has(r.err, text);
	MACSSH(&r, "-F", "none", "-o", proxy_closes, "h");
	CHECK_EQ(r.status, 255);
	CHECK(!strstr(r.err, "Bogus"));
	snprintf(path, sizeof(path), "%s/macssh/config", xdg);
	put_file(path, "Host h\n  Bogus 2\n");
	xdg_env = xdg;
	MACSSH(&r, "-o", proxy_closes, "h");
	snprintf(text, sizeof(text), "%s:2: ", path);
	has(r.err, text);

	/* Unknown keywords are refused under any Host, as by OpenSSH. */
	MACSSH(&r, "-o", proxy_closes, "other");
	has(r.err, text);

	/* What is under Host h is only for h. */
	put_file(path, "Host h\n  Port 2222\n");
	MACSSH(&r, "-o", proxy, "--probe", "h");
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "[h]:2222 ", 9));
	MACSSH(&r, "-o", proxy, "--probe", "other");
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "other ", 6));

	/* A relative one is not taken. */
	xdg_env = "relative";
	MACSSH(&r, "-o", proxy_closes, "h");
	has(r.err, "/.config/macssh/config:1: ");
	xdg_env = NULL;
	snprintf(path, sizeof(path), "%s/.config/macssh/config", dir);
	unlink(path);
}

TEST(probe)
{
	char text[2 * KH_ENTRY_MAX];
	struct result r;

	/* New: the line on stdout, the verdict on stderr, nothing added. */
	put_file(known, "");
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, line_for("testhost")));
	has(r.err, fp);
	read_file(known, text, sizeof(text));
	CHECK(!text[0]);

	/* After the host, -p, -q: the verdict is not said. */
	MACSSH(&r, "-F", "none", "-o", proxy, "testhost", "--probe", "-q",
	       "-p", "2222");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, line_for("[testhost]:2222")));
	CHECK(!r.err[0]);
	MACSSH(&r, "-F", "none", "-o", proxy, "-o", "LogLevel ERROR",
	       "--probe", "testhost");
	CHECK(!r.err[0]);
	MACSSH(&r, "-F", "none", "-o", proxy, "-o", "LogLevel ERROR", "-v",
	       "--probe", "testhost");
	has(r.err, fp);

	/* The first port given counts, as in OpenSSH. */
	MACSSH(&r, "-F", "none", "-o", proxy, "-o", "Port 2200", "-p",
	       "2222", "--probe", "testhost");
	CHECK(!strcmp(r.out, line_for("[testhost]:2200")));
	MACSSH(&r, "-F", "none", "-o", proxy, "-p", "2222", "-o", "Port 2200",
	       "--probe", "testhost");
	CHECK(!strcmp(r.out, line_for("[testhost]:2222")));

	/* Known: the line too. HashKnownHosts hashes it. */
	put_file(known, line_for("testhost"));
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, line_for("testhost")));
	MACSSH(&r, "-F", "none", "-o", proxy, "-o", "HashKnownHosts yes",
	       "--probe", "testhost");
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "|1|", 3));
}

TEST(outcomes)
{
	char text[2 * KH_ENTRY_MAX];
	struct result r;

	/* Reached, but no further yet. */
	put_file(known, line_for("testhost"));
	MACSSH(&r, "-F", "none", "-o", proxy, "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, fp);
	has(r.err, "no ssh-mldsa44-ed25519 key to log in with");
	CHECK(!r.out[0]);

	/* With --, what follows the host is the command. */
	MACSSH(&r, "-F", "none", "-o", proxy, "--", "testhost", "--probe");
	CHECK_EQ(r.status, 255);
	has(r.err, "no ssh-mldsa44-ed25519 key to log in with");

	/* Refused: a changed key, an unknown one, a server lacking. */
	put_file(known, "");
	MACSSH(&r, "-F", "none", "-o", proxy, "testhost");
	CHECK_EQ(r.status, 1);
	has(r.err, "no terminal to ask on");
	MACSSH(&r, "-F", "none", "-o", proxy, "-o",
	       "StrictHostKeyChecking yes", "--probe", "testhost");
	CHECK_EQ(r.status, 0);
	MACSSH(&r, "-F", "none", "-o", proxy, "-o",
	       "StrictHostKeyChecking yes", "testhost");
	CHECK_EQ(r.status, 1);
	MACSSH(&r, "-F", "none", "-o", proxy_no_strict, "--probe", "testhost");
	CHECK_EQ(r.status, 1);
	has(r.err, "does not offer strict key exchange");
	CHECK(!r.out[0]);

	/* Not a refusal: the server went away, or did not sign. */
	MACSSH(&r, "-F", "none", "-o", proxy_closes, "--probe", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "testhost closed the connection");

	/* Nor if it went before it read what we sent, and told us why. */
	MACSSH(&r, "-F", "none", "-o", proxy_full, "--probe", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "testhost closed the connection: too many connections "
	    "(12): \"full\"");
	MACSSH(&r, "-F", "none", "-o", proxy_sig_flip, "--probe", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "does not verify");

	/* The line cannot be printed. */
	out_kind = OUT_FULL;
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	out_kind = OUT_FILE;
	CHECK_EQ(r.status, 255);
	has(r.err, "cannot print the known_hosts line");

	/* Without HOME, the password file's home: here, not used. */
	snprintf(text, sizeof(text), "UserKnownHostsFile %s", known);
	no_home = true;
	MACSSH(&r, "-F", "none", "-o", proxy, "-o", text, "--probe",
	       "testhost");
	no_home = false;
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, line_for("testhost")));

	/* accept-new adds it, under ~/.ssh. */
	put_file(known, NULL);
	MACSSH(&r, "-F", "none", "-o", proxy, "-o",
	       "StrictHostKeyChecking accept-new", "testhost");
	CHECK_EQ(r.status, 255);
	read_file(known, text, sizeof(text));
	CHECK(!strcmp(text, line_for("testhost")));
	has(r.err, "added");

	/* A server that says nothing, for as long as we are to wait. */
	MACSSH(&r, "-F", "none", "-o", "ProxyCommand sleep 5", "-o",
	       "ConnectTimeout 1", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "testhost: no answer within 1 s (ConnectTimeout)");
}

/* Write a key to log in with and the host's own: the option for the first. */
static const char *set_up_login(void)
{
	static char identity[2 * PATH_SIZE];
	char key[PATH_SIZE];

	snprintf(key, sizeof(key), "%s/key", dir);
	snprintf(identity, sizeof(identity), "IdentityFile %s", key);
	put_file(key, test_user_key);
	put_file(known, line_for("testhost"));

	return identity;
}

/*
 * Under nohup the ProxyCommand ignores SIGHUP as macssh does, or the
 * session would end with the terminal all the same.
 */
TEST(nohup_proxy)
{
	const char *identity = set_up_login();
	struct result r;

	in_kind = IN_NOHUP;
	MACSSH(&r, "-F", "none", "-o", proxy_hup, "-o", identity, "testhost",
	       "cmd");
	CHECK_EQ(r.status, COMMAND_STATUS);
	CHECK(!strcmp(r.out, "out"));

	/* Without nohup, it ends that. */
	in_kind = IN_WRITE_ONLY;
	MACSSH(&r, "-F", "none", "-o", proxy_hup, "-o", identity, "testhost",
	       "cmd");
	CHECK_EQ(r.status, 255);
	in_kind = IN_OURS;
}

/*
 * A ProxyCommand that runs macssh with the same configuration, and so
 * itself: it ends. Should it not, the script does so a little later.
 */
TEST(proxy_loop)
{
	char text[4 * PATH_SIZE + sizeof(macssh_path)];
	char conf[PATH_SIZE], script[PATH_SIZE];
	char runs[PATH_SIZE];
	struct result r;
	size_t n = 0;

	snprintf(conf, sizeof(conf), "%s/loop.conf", dir);
	snprintf(script, sizeof(script), "%s/loop.sh", dir);
	snprintf(runs, sizeof(runs), "%s/loop.runs", dir);
	snprintf(text, sizeof(text), "Host *\nProxyCommand sh %s\n", script);
	put_file(conf, text);
	snprintf(text, sizeof(text), "echo >>%s\n"
		 "[ $(wc -l <%s) -gt 40 ] || exec %s -F %s testhost\n",
		 runs, runs, macssh_path, conf);
	put_file(script, text);
	put_file(runs, "");
	MACSSH(&r, "-F", conf, "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "testhost: ProxyCommand not run: SSH_PROXY_DEPTH is "
	    "\"32\", not a number below 32: does the configuration lead "
	    "back to itself?\n");
	read_file(runs, text, sizeof(text));

	while (text[n] == '\n')
		n++;

	CHECK_EQ(n, 32);
}

/*
 * A stdin that gives nothing, as it cannot be read, is at its end: the
 * command runs, and is told so.
 */
TEST(no_input)
{
	const char *identity = set_up_login();
	struct result r;

	for (in_kind = IN_WRITE_ONLY; in_kind < INS; in_kind++) {
		MACSSH(&r, "-F", "none", "-o", proxy_command, "-o", identity,
		       "testhost", "cmd");

		if (r.status != COMMAND_STATUS)
			fprintf(stderr, "stdin %d: %s\n", in_kind, r.err);

		CHECK_EQ(r.status, COMMAND_STATUS);
		CHECK(!strcmp(r.out, "out"));
	}

	/* A file that could not be read had some: our memory has none at 0. */
	bad_file = open("/proc/self/mem", O_RDONLY);
	CHECK(bad_file >= 0);
	in_kind = IN_BAD_FILE;
	MACSSH(&r, "-F", "none", "-o", proxy_command, "-o", identity,
	       "testhost", "cmd");
	CHECK_EQ(r.status, 255);
	has(r.err, "Input/output error");
	close(bad_file);
	in_kind = IN_OURS;
}

/* -T beats RequestTTY: the command is what is asked for first, and alone. */
TEST(no_pty)
{
	const char *identity = set_up_login();
	struct result r;

	in_kind = IN_WRITE_ONLY;
	MACSSH(&r, "-F", "none", "-o", proxy_command, "-o", identity, "-o",
	       "RequestTTY force", "-T", "testhost", "cmd");
	CHECK_EQ(r.status, COMMAND_STATUS);
	CHECK(!strcmp(r.out, "out"));

	/* Without it a pty is asked for, which this server does not expect. */
	MACSSH(&r, "-F", "none", "-o", proxy_command, "-o", identity, "-o",
	       "RequestTTY force", "testhost", "cmd");
	CHECK_EQ(r.status, 255);
	in_kind = IN_OURS;
}

/*
 * Output that could not be written makes the status 255, whatever the
 * command's is and also if that came first. A reader that leaves has all
 * it wanted, and stderr is not the command's result.
 */
TEST(output_lost)
{
	static const char *const says[OUTS] = {
		[OUT_FULL] = "stdout: No space left on device",
		[OUT_NO_TTY] = "stdout: Input/output error",
	};
	const char *identity = set_up_login();
	struct result r;

	for (out_kind = OUT_FILE; out_kind < OUTS; out_kind++) {
		bool lost = says[out_kind];

		/* The command ends with 0, and with 1. */
		for (int ends = 0; ends < 2; ends++) {
			MACSSH(&r, "-F", "none", "-o", proxy_ends[ends], "-o",
			       identity, "testhost", "cmd");
			CHECK_EQ(r.status, lost ? 255 : ends);

			has(r.err, lost ? says[out_kind] : "err");

			if (!lost)
				CHECK(!strstr(r.err, "stdout"));
		}

		/* So does one whose connection is lost after that. */
		MACSSH(&r, "-F", "none", "-o", proxy_ends_lost, "-o", identity,
		       "testhost", "cmd");
		CHECK_EQ(r.status, lost ? 255 : 0);
		has(r.err, "testhost closed the connection");

		if (out_kind == OUT_FILE)
			continue;

		/* It goes on for a while, and ends with 0 all the same. */
		MACSSH(&r, "-F", "none", "-o", proxy_ends_after, "-o",
		       identity, "testhost", "cmd");
		CHECK_EQ(r.status, lost ? 255 : 0);
	}

	out_kind = OUT_FILE;
	full_stderr = true;
	MACSSH(&r, "-F", "none", "-o", proxy_ends[0], "-o", identity,
	       "testhost", "cmd");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "out"));

	/* But stdout is, also if stderr fails after it. */
	out_kind = OUT_FULL;
	MACSSH(&r, "-F", "none", "-o", proxy_ends[0], "-o", identity,
	       "testhost", "cmd");
	CHECK_EQ(r.status, 255);
	out_kind = OUT_FILE;
	full_stderr = false;
}

/*
 * The server's words as text in a UTF-8 locale, but for what could
 * reorder or end the line; in any other, escaped.
 */
TEST(utf8)
{
	struct result r;

	locale_env = "C.UTF-8";
	MACSSH(&r, "-F", "none", "-o", proxy_utf8, "--probe", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, ": \"Hej S\xc3\xb8ren \\xe2\\x80\\xae!\"\n");
	locale_env = "C";
	MACSSH(&r, "-F", "none", "-o", proxy_utf8, "--probe", "testhost");
	has(r.err, ": \"Hej S\\xc3\\xb8ren \\xe2\\x80\\xae!\"\n");
	locale_env = NULL;
}

TEST(changed)
{
	uint8_t other[CRYPTO_SIG_PUB_LEN], priv[CRYPTO_SIG_PRIV_LEN];
	char line[KH_ENTRY_MAX + 1];
	struct crypto_sig_key *k;
	struct result r;

	CHECK_EQ(crypto_sig_key_generate(&k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k, other, sizeof(other)), 0);
	crypto_sig_key_free(k);
	mem_wipe(priv, sizeof(priv));
	CHECK_EQ(kh_entry(line, "testhost", other, false), 0);
	strcat(line, "\n");
	put_file(known, line);
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	CHECK_EQ(r.status, 1);
	has(r.err, "the host key has changed");
	CHECK(!r.out[0]);

	/* An empty name would hide that line, and the key would be new. */
	MACSSH(&r, "-F", "none", "-o", proxy, "-o",
	       "StrictHostKeyChecking accept-new", "-o",
	       "UserKnownHostsFile \"\"", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "UserKnownHostsFile needs a file");
	CHECK(!strstr(r.err, "post-quantum"));
}

/*
 * A HOME that is relative, or not ours, is not taken: the password
 * file's is. Seen in the file a failed write names, under a directory
 * that is not there, so nothing is written.
 */
TEST(home)
{
	static const char *const homes[] = { ".", "/" };
	struct result r;

	if (!geteuid())
		return;

	for (size_t i = 0; i < ARRAY_SIZE(homes); i++) {
		home_env = homes[i];
		MACSSH(&r, "-F", "none", "-o", proxy, "-o",
		       "StrictHostKeyChecking accept-new", "-o",
		       "UserKnownHostsFile ~/macssh-test-no-such-dir/kh",
		       "testhost");
		home_env = NULL;
		CHECK_EQ(r.status, 255);
		has(r.err, "cannot add testhost");
		CHECK(!strstr(r.err, " to ./"));
		CHECK(!strstr(r.err, " to //"));
		has(r.err, "/macssh-test-no-such-dir/kh: ");
	}
}

/* -l, user@ and User, as %r in ProxyCommand. */
TEST(user)
{
	char path[PATH_SIZE], user[PATH_SIZE];
	struct result r;

	snprintf(path, sizeof(path), "%s/user", dir);
	put_file(known, line_for("testhost"));
	MACSSH(&r, "-F", "none", "-o", proxy_user, "-l", "bob",
	       "alice@testhost", "--probe");
	CHECK_EQ(r.status, 0);
	read_file(path, user, sizeof(user));
	CHECK(!strcmp(user, "bob\n"));
	MACSSH(&r, "-F", "none", "-o", proxy_user, "alice@testhost", "-l",
	       "bob", "--probe");
	read_file(path, user, sizeof(user));
	CHECK(!strcmp(user, "alice\n"));

	/* The host is after the last @, as in OpenSSH. */
	MACSSH(&r, "-F", "none", "-o", proxy_user, "a@b@testhost", "--probe");
	CHECK_EQ(r.status, 0);
	read_file(path, user, sizeof(user));
	CHECK(!strcmp(user, "a@b\n"));
	CHECK(!strncmp(r.out, "testhost ", 9));
	MACSSH(&r, "-F", "none", "-o", proxy_user, "-o", "User carol",
	       "-l", "bob", "--probe", "testhost");
	read_file(path, user, sizeof(user));
	CHECK(!strcmp(user, "bob\n"));
	MACSSH(&r, "-F", "none", "-o", proxy_user, "-o", "User carol",
	       "--probe", "testhost");
	read_file(path, user, sizeof(user));
	CHECK(!strcmp(user, "carol\n"));

	/* A user name a shell would read apart is refused. */
	MACSSH(&r, "-F", "none", "-o", proxy_user, "-l", "a;b", "--probe",
	       "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "not a user name macSSH takes");
	unlink(path);
}

/* -q hides warnings, -v shows debug messages. */
TEST(levels)
{
	struct result r;

	put_file(known, "garbage\n@revoked testhost ssh-rsa AAAA\n");
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	CHECK(!strstr(r.err, "debug:"));
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-v", "testhost");
	has(r.err, "debug: ");
	has(r.err, "known_hosts:1: malformed");
	has(r.err, "known_hosts:2: revokes only a ssh-rsa key");
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-vv", "testhost");
	has(r.err, "known_hosts:1: malformed");

	/* Taken, but it cannot be added. */
	put_file(known, "");
	CHECK_EQ(chmod(known, 0400), 0);

	if (geteuid()) {
		MACSSH(&r, "-F", "none", "-o", proxy, "-o",
		       "StrictHostKeyChecking accept-new", "testhost");
		has(r.err, "warning: cannot add testhost");
		MACSSH(&r, "-F", "none", "-o", proxy, "-o",
		       "StrictHostKeyChecking accept-new", "-q", "testhost");
		CHECK(!strstr(r.err, "warning:"));
		has(r.err, "no ssh-mldsa44-ed25519 key to log in with");
	}

	CHECK_EQ(chmod(known, 0600), 0);
}

static void make_proxy(char *out, size_t size, const char *name,
		       const char *script)
{
	char path[PATH_SIZE];

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	put_file(path, script);
	snprintf(out, size, "ProxyCommand %s %s 2>/dev/null", peer_path, path);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	struct crypto_sig_key *k;
	char path[2 * PATH_SIZE];
	int n;

	n = slash ? (int)(slash - argv[0] + 1) : 0;

	(void)argc;

	/* The peer is built next to this test, macssh one level up. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer", n, argv[0]);
	snprintf(macssh_path, sizeof(macssh_path), "%.*s../macssh", n,
		 argv[0]);
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_cli");

	if (crypto_init())
		return EXIT_FAILURE;

	snprintf(path, sizeof(path), "%s/.ssh", dir);
	CHECK_EQ(mkdir(path, 0700), 0);
	snprintf(known, sizeof(known), "%s/.ssh/known_hosts", dir);
	snprintf(path, sizeof(path), "%s/.config", dir);
	CHECK_EQ(mkdir(path, 0700), 0);
	snprintf(path, sizeof(path), "%s/.config/macssh", dir);
	CHECK_EQ(mkdir(path, 0700), 0);
	snprintf(xdg, sizeof(xdg), "%s/xdg", dir);
	CHECK_EQ(mkdir(xdg, 0700), 0);
	snprintf(path, sizeof(path), "%s/macssh", xdg);
	CHECK_EQ(mkdir(path, 0700), 0);

	test_hex(SEED_HEX, priv, sizeof(priv));
	CHECK_EQ(crypto_sig_key_new(&k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k, pub, sizeof(pub)), 0);
	crypto_sig_key_free(k);
	mem_wipe(priv, sizeof(priv));
	CHECK_EQ(hostkey_fingerprint(pub, fp), 0);

	make_proxy(proxy, sizeof(proxy), "kexed", KEXED);
	make_proxy(proxy_command, sizeof(proxy_command), "command", COMMAND);
	snprintf(proxy_hup, sizeof(proxy_hup),
		 "ProxyCommand sh -c 'kill -HUP $$; exec %s %s/command' "
		 "2>/dev/null", peer_path, dir);
	make_proxy(proxy_no_strict, sizeof(proxy_no_strict), "no-strict",
		   NO_STRICT);
	make_proxy(proxy_closes, sizeof(proxy_closes), "closes", "close\n");
	make_proxy(proxy_full, sizeof(proxy_full), "full",
		   "deaf\nversion\nsleep 100\n"
		   "packet 01 0000000c 00000004 66756c6c 00000000\n");

	make_proxy(proxy_ends[0], sizeof(proxy_ends[0]), "ends-0", ENDS("00"));
	make_proxy(proxy_ends[1], sizeof(proxy_ends[1]), "ends-1", ENDS("01"));
	make_proxy(proxy_ends_after, sizeof(proxy_ends_after), "ends-after",
		   ENDS_AFTER);
	make_proxy(proxy_ends_lost, sizeof(proxy_ends_lost), "ends-lost",
		   ENDS_LOST);

	/* "Hej Søren", U+202E RIGHT-TO-LEFT OVERRIDE, "!" */
	make_proxy(proxy_utf8, sizeof(proxy_utf8), "utf8",
		   "version\nexpect-version\npacket 01 0000000b 0000000f "
		   "48656a20 53 c3b8 72656e20 e280ae 21 00000000\n"
		   "sleep 1000\n");
	make_proxy(proxy_sig_flip, sizeof(proxy_sig_flip), "sig-flip",
		   SIG_FLIP);
	snprintf(proxy_user, sizeof(proxy_user),
		 "ProxyCommand sh -c 'echo %%r >%s/user; exec %s %s/kexed' "
		 "2>/dev/null", dir, peer_path, dir);

	RUN(usage);
	RUN(config_errors);
	RUN(dump);
	RUN(query);
	RUN(probe);
	RUN(outcomes);
	RUN(proxy_loop);
	RUN(output_lost);
	RUN(utf8);
	RUN(changed);
	RUN(user);
	RUN(levels);
	RUN(no_input);
	RUN(no_pty);
	RUN(nohup_proxy);
	RUN(home);
	crypto_exit();

	return test_result();
}
