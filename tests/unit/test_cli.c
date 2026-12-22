// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The macssh command line, run as a program against the scripted peer
 * through ProxyCommand, with HOME in a temporary directory and no
 * terminal.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/hostkey.h"
#include "client/knownhosts.h"
#include "crypto/crypto.h"
#include "util/mem.h"

/* The peer's fixed host key: 32 bytes of ML-DSA seed, 32 of Ed25519. */
#define SEED_HEX	"000102030405060708090a0b0c0d0e0f" \
			"101112131415161718191a1b1c1d1e1f" \
			"202122232425262728292a2b2c2d2e2f" \
			"303132333435363738393a3b3c3d3e3f"
#define KEXED		"version\nexpect-version\nhostkey " SEED_HEX \
			"\nkex\nexpect 1\n"
#define NO_STRICT	"version\nexpect-version\nkex no-strict\nsleep 2000\n"
#define SIG_FLIP	"version\nexpect-version\nkex sig-flip\nsleep 2000\n"

#define ARGS_MAX	32
#define PATH_SIZE	(TEST_DIR_MAX + 64)
#define OUT_MAX		16384

static char macssh_path[4096], peer_path[4096];
static char dir[TEST_DIR_MAX], known[PATH_SIZE], xdg[PATH_SIZE];
static char proxy[8192], proxy_no_strict[8192], proxy_closes[8192];
static char proxy_sig_flip[8192], proxy_user[8192], proxy_utf8[8192];
static uint8_t pub[CRYPTO_SIG_PUB_LEN];
static char fp[HOSTKEY_FP_SIZE];

/* XDG_CONFIG_HOME for the next runs, or NULL. */
static const char *xdg_env;
/* LC_ALL for the run, if any. */
static const char *locale_env;
/* Run without HOME, or with this one; with stdout on /dev/full. */
static bool no_home, full_stdout;
static const char *home_env;
/* What macssh is run under, if anything: a program and its arguments. */
static const char *const *wrap;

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

/* Run macssh with @args, in a session of its own: no terminal. */
static void run(struct result *res, const char *const *args)
{
	char home[PATH_SIZE], xdg_var[2 * PATH_SIZE], locale_var[PATH_SIZE];
	FILE *out = tmpfile(), *err = tmpfile();
	char *argv[ARGS_MAX], *envp[5];
	int n = 0, e = 0, status;
	pid_t pid;

	CHECK(out && err);

	for (const char *const *w = wrap; w && *w; w++)
		argv[n++] = (char *)*w;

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
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		setsid();
		dup2(full_stdout ? open("/dev/full", O_WRONLY) : fileno(out),
		     STDOUT_FILENO);
		dup2(fileno(err), STDERR_FILENO);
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
		{ "-j", "h" },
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
		{ "h", "-j" },
		{ "ssh://h" },
	};
	struct result r;

	run(&r, (const char *const[]){ NULL });
	CHECK_EQ(r.status, 255);
	has(r.err, "usage: macssh [-GqtTvxy] [-E log_file]");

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
	MACSSH(&r, "-qj", "h");
	has(r.err, "macssh: error: unknown option -j\n");
	CHECK(!strstr(r.err, "invalid option"));
	MACSSH(&r, "--nope", "h");
	has(r.err, "macssh: error: unknown option --nope\n");
	CHECK(!strstr(r.err, "unrecognized option"));

	/* Not the last of its group, and after a long one. */
	MACSSH(&r, "--probe", "-jq", "h");
	has(r.err, "macssh: error: unknown option -j\n");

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

/* -G prints the configuration as OpenSSH's does, and connects nowhere. */
TEST(dump)
{
	char path[2 * PATH_SIZE];
	struct result r;

	/* As git's variant probe runs it: ssh -G [-p port] [-o ...] host. */
	MACSSH(&r, "-F", "none", "-G", "-p", "2200", "-o",
	       "SendEnv=GIT_PROTOCOL", "-o", "ProxyCommand=false", "u@h");
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "host h\nuser u\nhostname h\nport 2200\n",
		       strlen("host h\nuser u\nhostname h\nport 2200\n")));
	has(r.out, "\nsendenv GIT_PROTOCOL\n");
	has(r.out, "\nproxycommand false\n");
	has(r.out, "\nkexalgorithms mlkem768x25519-sha256\n");
	CHECK(!r.err[0]);

	/* Options after the host, -t and -v, as the command line set them. */
	MACSSH(&r, "-F", "none", "h", "-G", "-tt", "-v");
	CHECK_EQ(r.status, 0);
	has(r.out, "\nrequesttty force\n");
	has(r.out, "\nloglevel DEBUG\n");

	/* What OpenSSH's scp passes, -x many times in one argument too. */
	MACSSH(&r, "-F", "none", "-G", "-xxxxxxxxxxxxxxxx",
	       "-oPermitLocalCommand=no", "-oClearAllForwardings=yes",
	       "-oRequestTTY=no", "-oControlMaster=no", "-oForwardAgent=no",
	       "h");
	CHECK_EQ(r.status, 0);
	has(r.out, "\ncontrolmaster false\n");
	has(r.out, "\nclearallforwardings yes\n");
	has(r.out, "\nforwardx11 no\n");
	has(r.out, "\npermitlocalcommand no\n");
	has(r.out, "\nrequesttty false\n");
	has(r.out, "\nforwardagent no\n");

	/* RefuseConnection ends it, as OpenSSH's does, -G or not. */
	MACSSH(&r, "-F", "none", "-G", "-o", "RefuseConnection=closed", "h");
	CHECK_EQ(r.status, 255);
	has(r.err, "RefuseConnection: closed");
	CHECK(!r.out[0]);

	/* RemoteCommand, or a command, not both. */
	MACSSH(&r, "-F", "none", "-G", "-o", "RemoteCommand=echo %h", "h");
	CHECK_EQ(r.status, 0);
	has(r.out, "\nremotecommand echo h\n");
	MACSSH(&r, "-F", "none", "-G", "-o", "RemoteCommand=ls", "h", "pwd");
	CHECK_EQ(r.status, 255);
	has(r.err, "there is a command, and RemoteCommand ls: only one");
	MACSSH(&r, "-F", "none", "-G", "-oForwardAgent=yes", "h");
	CHECK_EQ(r.status, 255);
	has(r.err, "not in macSSH yet: ForwardAgent takes no");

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
	full_stdout = true;
	MACSSH(&r, "-F", "none", "-G", "h");
	full_stdout = false;
	CHECK_EQ(r.status, 255);
	has(r.err, "cannot print the configuration");
	unlink(path);
}

/*
 * Write what comes to the socket @fd to the file @path, a datagram a
 * line, up to an empty one. A program of its own does, as the queue is
 * short and a sender waits for room.
 */
static pid_t keep_datagrams(int fd, const char *path)
{
	pid_t pid = fork();
	char msg[OUT_MAX];
	ssize_t n;
	FILE *f;

	CHECK(pid >= 0);

	if (pid)
		return pid;

	f = fopen(path, "w");

	while (f && (n = recv(fd, msg, sizeof(msg), 0)) > 0) {
		fwrite(msg, 1, n, f);
		fputc('\n', f);
	}

	_exit(!f || fclose(f));
}

/*
 * -y: the messages go to the system log, at SyslogFacility, and not to
 * stderr. macssh runs in a user and mount namespace where a socket of
 * the test's is bound over /dev/log.
 */
TEST(syslog)
{
	static char got[1 << 17];	/* a trace of it all fits */
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	static const char *const ns[] = {
		"/usr/bin/unshare", "-Urm", "/bin/sh", "-c",
		"mount --bind \"$1\" \"$(readlink -f /dev/log)\" && shift && "
		"exec \"$@\"", "sh", NULL, NULL,
	};
	const char *args[ARRAY_SIZE(ns)];
	static const struct {
		const char *name;
		int number;
	} names[] = {
		{ "USER", 1 }, { "DAEMON", 3 }, { "AUTH", 4 },
		{ "AUTHPRIV", 10 }, { "LOCAL0", 16 }, { "LOCAL1", 17 },
		{ "LOCAL2", 18 }, { "LOCAL4", 20 }, { "LOCAL5", 21 },
		{ "LOCAL6", 22 }, { "LOCAL7", 23 },
	};
	char path[PATH_SIZE];
	char opt[64], *end;
	struct result r;
	pid_t pid;
	int fd, n;

	if (system("/usr/bin/unshare -Urm /bin/true 2>/dev/null") ||
	    access("/dev/log", F_OK)) {
		fprintf(stderr, "syslog: no user namespace or /dev/log here, "
			"so -y is not tested\n");
		return;
	}

	/* AF_UNIX takes short names only. */
	n = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/log.sock", dir);
	CHECK((size_t)n < sizeof(sun.sun_path));

	if ((size_t)n >= sizeof(sun.sun_path)) {
		fprintf(stderr, "%s is too long for a socket's name: set "
			"TMPDIR shorter\n", dir);
		return;
	}

	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, (struct sockaddr *)&sun, sizeof(sun)), 0);
	memcpy(args, ns, sizeof(ns));
	args[ARRAY_SIZE(ns) - 2] = sun.sun_path;
	snprintf(path, sizeof(path), "%s/syslog", dir);
	pid = keep_datagrams(fd, path);
	wrap = args;
	MACSSH(&r, "-F", "none", "-o", proxy, "-y", "-o",
	       "SyslogFacility=LOCAL3", "--probe", "testhost");
	CHECK_EQ(r.status, 0);
	CHECK(!strstr(r.err, "mlkem768x25519-sha256"));

	/* An error, after a warning, with all there is to debug. */
	MACSSH(&r, "-F", "none", "-o", proxy, "-y", "-vvv", "-o",
	       "SyslogFacility=LOCAL3", "-o",
	       "StrictHostKeyChecking accept-new", "-o",
	       "UserKnownHostsFile /proc/none/known_hosts", "testhost");
	wrap = NULL;
	CHECK_EQ(r.status, 255);
	CHECK(!r.err[0]);

	/* Each facility, by its number in RFC 5424, as an INFO message. */
	wrap = args;

	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		snprintf(opt, sizeof(opt), "SyslogFacility=%s", names[i].name);
		MACSSH(&r, "-F", "none", "-o", proxy, "-y", "-o", opt,
		       "--probe", "testhost");
		CHECK_EQ(r.status, 0);
	}

	wrap = NULL;

	/* An empty datagram ends it. */
	CHECK_EQ(sendto(fd, "", 0, 0, (struct sockaddr *)&sun, sizeof(sun)),
		 0);
	CHECK_EQ(waitpid(pid, NULL, 0), pid);
	read_file(path, got, sizeof(got));
	unlink(path);
	has(got, "macssh[");
	has(got, "mlkem768x25519-sha256");
	has(got, "]: warning: cannot add");
	has(got, "]: error: ");
	has(got, "]: debug1: ");
	has(got, "]: debug3: packet sent #0: 20 KEXINIT, ");

	/* One message each, after those of LOCAL3. */
	end = got + strlen(got);

	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		char *at;

		snprintf(opt, sizeof(opt), "\n<%d>", names[i].number * 8 + 6);
		at = strstr(got, opt);
		CHECK(at && strstr(at, "mlkem768x25519-sha256"));
		end = at && at < end ? at : end;
	}

	*end = '\0';

	/* LOCAL3 is 19; error is 3, warning 4, info 6 and debug 7. */
	for (char *s = strtok(got, "\n"); s; s = strtok(NULL, "\n")) {
		const char *pri = "<158>";

		if (strstr(s, "]: error: "))
			pri = "<155>";
		else if (strstr(s, "]: warning: "))
			pri = "<156>";
		else if (strstr(s, "]: debug"))
			pri = "<159>";

		CHECK(!strncmp(s, pri, strlen(pri)));
	}

	close(fd);
	unlink(sun.sun_path);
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
	MACSSH(&r, "-F", "none", "-o", proxy, "-o", "BatchMode yes",
	       "testhost");
	CHECK_EQ(r.status, 1);
	has(r.err, "BatchMode asks nothing");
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
	MACSSH(&r, "-F", "none", "-o", proxy_sig_flip, "--probe", "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "does not verify");

	/* The line cannot be printed. */
	full_stdout = true;
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	full_stdout = false;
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
	char path[2 * PATH_SIZE], text[OUT_MAX];
	struct result r;

	put_file(known, "garbage\n");
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "testhost");
	CHECK(!strstr(r.err, "debug1:"));
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-v", "testhost");
	has(r.err, "debug1: ");
	has(r.err, "known_hosts:1: malformed, skipped");
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-vv", "testhost");
	has(r.err, "known_hosts:1: malformed, skipped");

	/* LogVerbose: from where it names, without -v, saying where. */
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-o",
	       "LogVerbose knownhosts.c:*", "testhost");
	has(r.err, "debug1: knownhosts.c:");
	has(r.err, "known_hosts:1: malformed, skipped");

	/* The trace of messages too, which -v does not reach. */
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-o",
	       "LogVerbose trace.c:*", "testhost");
	has(r.err, "debug3: trace.c:trace_packet():");
	has(r.err, "packet sent #0: 20 KEXINIT, ");
	has(r.err, "packet taken #0: 20 KEXINIT, ");

	/* -E: all of it in the file, none on stderr. */
	snprintf(path, sizeof(path), "%s/log", dir);
	MACSSH(&r, "-F", "none", "-o", proxy, "--probe", "-v", "-E", path,
	       "testhost");
	CHECK_EQ(r.status, 0);
	CHECK(!r.err[0]);
	read_file(path, text, sizeof(text));
	has(text, "debug1: ");
	has(text, "known_hosts:1: malformed, skipped");
	has(text, "mlkem768x25519-sha256");

	/* Programs we start do not get the log's descriptor. */
	snprintf(text, sizeof(text),
		 "ProxyCommand ls -l /proc/self/fd >%s/fds 2>&1", dir);
	MACSSH(&r, "-F", "none", "-o", text, "-E", path, "testhost");
	CHECK_EQ(r.status, 255);
	snprintf(text, sizeof(text), "%s/fds", dir);
	read_file(text, r.out, sizeof(r.out));
	unlink(text);
	has(r.out, "/fds");
	CHECK(!strstr(r.out, path));

	/* To a file or to syslog, not both. */
	MACSSH(&r, "-F", "none", "-y", "-E", path, "testhost");
	CHECK_EQ(r.status, 255);
	has(r.err, "-E and -y: ");
	MACSSH(&r, "-F", "none", "-E", "/nonexistent/log", "-o", proxy,
	       "--probe", "testhost");
	CHECK_EQ(r.status, 255);
	CHECK(!strstr(r.err, "mlkem768x25519-sha256"));
	has(r.err, "cannot open /nonexistent/log for the log");
	unlink(path);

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
	make_proxy(proxy_no_strict, sizeof(proxy_no_strict), "no-strict",
		   NO_STRICT);
	make_proxy(proxy_closes, sizeof(proxy_closes), "closes", "close\n");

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
	RUN(syslog);
	RUN(dump);
	RUN(probe);
	RUN(outcomes);
	RUN(utf8);
	RUN(changed);
	RUN(user);
	RUN(levels);
	RUN(home);
	crypto_exit();

	return test_result();
}
