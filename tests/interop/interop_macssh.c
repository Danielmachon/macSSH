// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The macssh program against OpenSSH's sshd -i through ProxyCommand:
 * first contact on a terminal, the known_hosts files both write and
 * read, refusals, and what sshd's log says macssh sent it.
 *
 * usage: interop_macssh DIR, the directory tests/ext/openssh.sh built in.
 */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utmp.h>

#include "../unit/test.h"
#include "util/mem.h"

#define OPENSSH		"openssh-10.6p2"
#define HOST		"interop-host"
#define PATH_SIZE	4352
#define OUT_MAX		65536
#define WAIT_MS		10000
#define ARGS_MAX	32
#define POLL_MS		100
#define AGENT_STEP_MS	10
/* The ends of a pipe(2). */
enum { PIPE_READ, PIPE_WRITE, PIPE_ENDS };

static const char *dir;
static char macssh_path[4096], run_dir[4096], home[2 * PATH_SIZE];
static char known[2 * PATH_SIZE], keygen[PATH_SIZE], agent_bin[PATH_SIZE];
/* "HOST ssh-mldsa44-ed25519 BASE64", as known_hosts lists sshd's key. */
static char host_line[16384];

/* What a run printed, and how it ended. */
struct result {
	int status;	/* the exit status, or -1 */
	char out[OUT_MAX], err[OUT_MAX];
};

/* sshd's HostKey lines, if not its ML-DSA and Ed25519 keys. */
static const char *host_keys;

/*
 * The ProxyCommand option for sshd with the config lines @extra, its
 * log in @log.
 */
static const char *proxy(const char *name, const char *extra, char *log)
{
	char cfg[PATH_SIZE], keys[3 * PATH_SIZE];
	static char opt[3 * PATH_SIZE];
	FILE *f;

	snprintf(cfg, sizeof(cfg), "%s/%s.cfg", run_dir, name);
	snprintf(log, PATH_SIZE, "%s/%s.log", run_dir, name);
	unlink(log);
	f = fopen(cfg, "w");
	CHECK(f);

	if (!f)
		exit(EXIT_FAILURE);

	snprintf(keys, sizeof(keys), "HostKey %s/keys/host_mldsa\n"
		 "HostKey %s/keys/host_ed25519\n", dir, dir);
	fprintf(f,
		"%s"
		"PidFile none\n"
		"StrictModes no\n"
		"SshdSessionPath %s/" OPENSSH "/sshd-session\n"
		"SshdAuthPath %s/" OPENSSH "/sshd-auth\n"
		"AuthorizedKeysFile %s/keys/user_mldsa.pub\n"
		"LogLevel DEBUG3\n"
		"%s",
		host_keys ? host_keys : keys, dir, dir, dir,
		extra ? extra : "");
	fclose(f);
	snprintf(opt, sizeof(opt),
		 "ProxyCommand %s/" OPENSSH "/sshd -i -f %s -E %s", dir, cfg,
		 log);

	return opt;
}

static void make_argv(char **argv, const char *const *args)
{
	int n = 0;

	argv[n++] = macssh_path;
	argv[n++] = "-F";
	argv[n++] = "none";
	argv[n++] = "-o";
	argv[n++] = "GlobalKnownHostsFile none";

	for (; *args && n + 1 < ARGS_MAX; args++)
		argv[n++] = (char *)*args;

	argv[n] = NULL;
}

/* What a run reads as its stdin; NULL for /dev/null. */
static const char *stdin_path;
/* Run with stderr closed, and stdin too. */
static bool closed_err, closed_in;
/* What is typed on a run's terminal at once. */
static const char *pty_input;

/* With room for SSH_AUTH_SOCK. */
static char *envp[] = { home, "PATH=/usr/bin:/bin", NULL, NULL };
/* -o IdentityFile with the key sshd takes. */
static char identity[2 * PATH_SIZE];

static void slurp(FILE *f, char *out)
{
	size_t n;

	rewind(f);
	n = fread(out, 1, OUT_MAX - 1, f);
	out[n] = '\0';
	fclose(f);
}

/* Run macssh with @args, without a terminal. */
static void run(struct result *res, const char *const *args)
{
	FILE *out = tmpfile(), *err = tmpfile();
	char *argv[ARGS_MAX];
	int status;
	pid_t pid;

	CHECK(out && err);
	make_argv(argv, args);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		int in = open(stdin_path ? stdin_path : "/dev/null", O_RDONLY);

		setsid();

		/* As a shell starts it, whatever we ignore here. */
		signal(SIGPIPE, SIG_DFL);
		dup2(in, STDIN_FILENO);
		dup2(fileno(out), STDOUT_FILENO);
		dup2(fileno(err), STDERR_FILENO);

		if (closed_in)
			close(STDIN_FILENO);

		if (closed_err)
			close(STDERR_FILENO);

		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	res->status = -1;

	if (waitpid(pid, &status, 0) == pid && WIFEXITED(status))
		res->status = WEXITSTATUS(status);

	slurp(out, res->out);
	slurp(err, res->err);
}

/*
 * Run macssh with @args on a terminal of its own, typing @answer once
 * it asks. Everything shown is in out.
 */
static void run_pty(struct result *res, const char *const *args,
		    const char *answer)
{
	char *argv[ARGS_MAX];
	int master, status;
	size_t n = 0;
	pid_t pid;

	make_argv(argv, args);
	fflush(stderr);
	pid = forkpty(&master, NULL, NULL, NULL);
	CHECK(pid >= 0);

	if (pid < 0)
		return;

	if (!pid) {
		signal(SIGPIPE, SIG_DFL);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	/* Typed now, it waits in the terminal until it is read. */
	if (pty_input)
		CHECK_EQ(write(master, pty_input, strlen(pty_input)),
			 (ssize_t)strlen(pty_input));

	for (;;) {
		struct pollfd p = { .fd = master, .events = POLLIN };
		ssize_t got;

		if (poll(&p, 1, WAIT_MS) != 1)
			break;

		got = read(master, res->out + n, OUT_MAX - 1 - n);

		/* EIO once macssh has ended. */
		if (got <= 0)
			break;

		n += got;
		res->out[n] = '\0';

		if (answer && strstr(res->out, "? ")) {
			CHECK_EQ(write(master, answer, strlen(answer)),
				 (ssize_t)strlen(answer));
			answer = NULL;
		}
	}

	res->out[n] = '\0';
	res->err[0] = '\0';
	close(master);
	res->status = -1;

	if (waitpid(pid, &status, 0) == pid && WIFEXITED(status))
		res->status = WEXITSTATUS(status);
}

#define MACSSH(res, ...) \
	run(res, (const char *const[]){ __VA_ARGS__, NULL })
#define MACSSH_PTY(res, answer, ...) \
	run_pty(res, (const char *const[]){ __VA_ARGS__, NULL }, answer)

static void has(const char *text, const char *what)
{
	if (!strstr(text, what))
		fprintf(stderr, "wanted \"%s\" in: %s\n", what, text);

	CHECK(strstr(text, what));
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

static void put_known(const char *text)
{
	FILE *f;

	unlink(known);

	if (!text)
		return;

	f = fopen(known, "w");
	CHECK(f && fputs(text, f) >= 0);

	if (f)
		fclose(f);

	CHECK_EQ(chmod(known, 0600), 0);
}

/* What sshd logged, waiting a moment for it to finish writing. */
static void read_log(const char *log, char *out, size_t size)
{
	struct timespec wait = { 0, 100000000 };

	for (int i = 0; i < 20; i++) {
		read_file(log, out, size);

		if (strstr(out, "Received disconnect") ||
		    strstr(out, "Unable to negotiate"))
			break;

		nanosleep(&wait, NULL);
	}
}

static int count(const char *text, const char *what)
{
	int n = 0;

	for (const char *p = text; (p = strstr(p, what)); p += strlen(what))
		n++;

	return n;
}

/* Whether ssh-keygen -F finds @name in known_hosts. */
static bool keygen_finds(const char *name)
{
	char cmd[4 * PATH_SIZE];

	snprintf(cmd, sizeof(cmd), "%s -F %s -f %s >/dev/null", keygen, name,
		 known);

	return system(cmd) == 0;
}

/* The known_hosts line for HOST with the key in @pub_path, in @out. */
static void key_line(const char *pub_path, char *out, size_t size)
{
	char pub[8192], *sp;

	read_file(pub_path, pub, sizeof(pub));
	pub[strcspn(pub, "\n")] = '\0';
	sp = strchr(pub, ' ');
	sp = sp ? strchr(sp + 1, ' ') : NULL;
	if (sp)
		*sp = '\0';

	snprintf(out, size, HOST " %s", pub);
}

static void line_with_newline(char *out, size_t size)
{
	snprintf(out, size, "%s\n", host_line);
}

TEST(first_contact)
{
	static char text[OUT_MAX], log_text[OUT_MAX];
	char log[PATH_SIZE], fp[128], answer[160];
	struct result r;
	const char *p;

	/* yes: added, and OpenSSH finds it. */
	put_known(NULL);
	MACSSH_PTY(&r, "yes\n", "-o", proxy("first", NULL, log), "-o",
		   identity, HOST, "echo logged-in");
	CHECK_EQ(r.status, 0);
	has(r.out, "The authenticity of host '" HOST "' cannot be "
		   "established.");
	has(r.out, "logged-in");
	read_file(known, text, sizeof(text));
	line_with_newline(log_text, sizeof(log_text));
	CHECK(!strcmp(text, log_text));
	CHECK(keygen_finds(HOST));

	/* Goodbye: SSH_DISCONNECT_BY_APPLICATION. */
	read_log(log, log_text, sizeof(log_text));
	has(log_text, "Received disconnect from UNKNOWN port 65535:11:");

	/* The fingerprint pasted, as shown. */
	p = strstr(r.out, "fingerprint is ");
	CHECK(p);

	if (!p)
		return;

	snprintf(fp, sizeof(fp), "%.*s", (int)strcspn(p + 15, ".\r\n"),
		 p + 15);
	snprintf(answer, sizeof(answer), "%s\n", fp);
	put_known(NULL);
	MACSSH_PTY(&r, answer, "-o", proxy("first-fp", NULL, log), HOST);
	CHECK_EQ(r.status, 255);
	CHECK(keygen_finds(HOST));

	/* no: refused, and sshd is told the key could not be verified. */
	put_known("");
	MACSSH_PTY(&r, "no\n", "-o", proxy("first-no", NULL, log), HOST);
	CHECK_EQ(r.status, 1);
	has(r.out, "was not taken");
	read_file(known, text, sizeof(text));
	CHECK(!text[0]);
	read_log(log, log_text, sizeof(log_text));
	has(log_text, "Received disconnect from UNKNOWN port 65535:9:");
}

TEST(accept_new)
{
	static char text[OUT_MAX], want[OUT_MAX];
	char log[PATH_SIZE];
	struct result r;

	put_known(NULL);
	MACSSH(&r, "-o", proxy("accept-new", NULL, log), "-o",
	       "StrictHostKeyChecking accept-new", HOST);
	CHECK_EQ(r.status, 255);
	has(r.err, "added to ");
	read_file(known, text, sizeof(text));
	line_with_newline(want, sizeof(want));
	CHECK(!strcmp(text, want));
	CHECK(keygen_finds(HOST));

	/* Known now, with no change to the file. */
	MACSSH(&r, "-o", proxy("known", NULL, log), "-o", identity, HOST,
	       "true");
	CHECK_EQ(r.status, 0);
	has(r.err, "known_hosts:1");
	read_file(known, text, sizeof(text));
	CHECK(!strcmp(text, want));
}

TEST(hashed)
{
	static char text[OUT_MAX], want[OUT_MAX];
	char log[PATH_SIZE], cmd[4 * PATH_SIZE];
	struct result r;

	/* Written hashed, and found by ssh-keygen -F. */
	put_known(NULL);
	MACSSH(&r, "-o", proxy("hash", NULL, log), "-o",
	       "StrictHostKeyChecking accept-new", "-o", "HashKnownHosts yes",
	       HOST);
	CHECK_EQ(r.status, 255);
	read_file(known, text, sizeof(text));
	CHECK(!strncmp(text, "|1|", 3));
	CHECK(keygen_finds(HOST));
	MACSSH(&r, "-o", proxy("hash-known", NULL, log), "--probe", HOST);
	CHECK_EQ(r.status, 0);
	has(r.err, "known_hosts:1");

	/* Hashed by ssh-keygen -H, and found by macssh. */
	line_with_newline(want, sizeof(want));
	put_known(want);
	snprintf(cmd, sizeof(cmd), "%s -H -f %s >/dev/null 2>&1", keygen,
		 known);
	CHECK_EQ(system(cmd), 0);
	read_file(known, text, sizeof(text));
	CHECK(!strncmp(text, "|1|", 3));
	MACSSH(&r, "-o", proxy("keygen-hash", NULL, log), "--probe", HOST);
	CHECK_EQ(r.status, 0);
	has(r.err, "known_hosts:1");
}

TEST(changed_and_revoked)
{
	char log[PATH_SIZE], pub[PATH_SIZE], user_key[8192];
	static char text[OUT_MAX], log_text[OUT_MAX];
	struct result r;

	/* Another ML-DSA key listed for the host: the user's key. */
	snprintf(pub, sizeof(pub), "%s/keys/user_mldsa.pub", dir);
	read_file(pub, user_key, sizeof(user_key));
	user_key[strcspn(user_key, "\n")] = '\0';
	*strrchr(user_key, ' ') = '\0';
	snprintf(text, sizeof(text), HOST " %s\n", user_key);
	put_known(text);
	MACSSH(&r, "-o", proxy("changed", NULL, log), "-o",
	       "StrictHostKeyChecking accept-new", HOST);
	CHECK_EQ(r.status, 1);
	has(r.err, "the host key has changed");
	has(r.err, "remove line 1 of");
	read_log(log, log_text, sizeof(log_text));
	has(log_text, "Received disconnect from UNKNOWN port 65535:9:");

	/* Revoked, though listed too. */
	snprintf(text, sizeof(text), "%s\n@revoked * %s\n", host_line,
		 strchr(host_line, ' ') + 1);
	put_known(text);
	MACSSH(&r, "-o", proxy("revoked", NULL, log), "--probe", HOST);
	CHECK_EQ(r.status, 1);
	has(r.err, "is revoked in");
	CHECK(!r.out[0]);
}

TEST(refusals)
{
	static char log_text[OUT_MAX];
	char log[PATH_SIZE];
	struct result r;

	MACSSH(&r, "-o", proxy("no-mlkem", "KexAlgorithms curve25519-sha256\n",
			       log), "--probe", HOST);
	CHECK_EQ(r.status, 1);
	has(r.err, "curve25519-sha256");

	/* sshd finds no match either, and ends first. */
	read_log(log, log_text, sizeof(log_text));
	has(log_text, "Unable to negotiate");

	/* As OpenSSH 9.0 to 9.8 offer by default: sntrup761, no ML-KEM. */
	MACSSH(&r, "-o", proxy("openssh-9.8", "KexAlgorithms "
			       "sntrup761x25519-sha512@openssh.com,"
			       "curve25519-sha256,curve25519-sha256@libssh.org,"
			       "ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
			       "ecdh-sha2-nistp521,"
			       "diffie-hellman-group-exchange-sha256,"
			       "diffie-hellman-group16-sha512,"
			       "diffie-hellman-group18-sha512,"
			       "diffie-hellman-group14-sha256\n", log),
	       "--probe", HOST);
	CHECK_EQ(r.status, 1);
	has(r.err, "has no post-quantum key exchange in common");
	has(r.err, "offers key exchange: sntrup761x25519-sha512@openssh.com,"
		   "curve25519-sha256,");
	has(r.err, "is OpenSSH 8.5 to 9.8's, which macSSH does not take");
	CHECK(!r.out[0]);

	/* As OpenSSH 9.9 to 10.5: ML-KEM, but no ML-DSA host key. */
	MACSSH(&r, "-o", proxy("no-mldsa", "HostKeyAlgorithms ssh-ed25519\n",
			       log), "--probe", HOST);
	CHECK_EQ(r.status, 1);
	has(r.err, "has no post-quantum host key");
	has(r.err, "offers host keys: ssh-ed25519\n");
}

/* A key file in the run directory, made by ssh-keygen, with @mode. */
static void make_key(const char *name, const char *pass, mode_t mode,
		     char *opt, size_t size)
{
	char path[2 * PATH_SIZE], cmd[6 * PATH_SIZE];

	snprintf(path, sizeof(path), "%s/%s", run_dir, name);
	snprintf(cmd, sizeof(cmd), "test -f %s || %s -q -t mldsa44-ed25519 "
		 "-N '%s' -f %s", path, keygen, pass, path);
	CHECK_EQ(system(cmd), 0);
	CHECK_EQ(chmod(path, mode), 0);
	snprintf(opt, size, "IdentityFile %s", path);
}

/* Whether the child @pid has ended; it is still to be waited for. */
static bool has_ended(pid_t pid)
{
	siginfo_t info = { 0 };

	return waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) ||
	       info.si_pid;
}

TEST(login)
{
	char wrong[3 * PATH_SIZE], enc[3 * PATH_SIZE], open_key[3 * PATH_SIZE];
	char sock[2 * PATH_SIZE], sock_env[3 * PATH_SIZE], cmd[6 * PATH_SIZE];
	char log[PATH_SIZE], extra[8 * PATH_SIZE];
	static char known_line[OUT_MAX];
	struct result r;
	int err = -1;
	pid_t pid;
	FILE *f;

	line_with_newline(known_line, sizeof(known_line));
	put_known(known_line);
	MACSSH(&r, "-o", proxy("login", NULL, log), "-o", identity, HOST,
	       "true");

	/* A banner with CRLF line ends, as RFC 4252 section 5.4 has them. */
	snprintf(cmd, sizeof(cmd), "%s/banner", run_dir);
	f = fopen(cmd, "w");
	CHECK(f && fputs("first line\r\nsecond line\r\n", f) >= 0);

	if (f)
		fclose(f);

	snprintf(extra, sizeof(extra), "Banner %s\n", cmd);
	MACSSH(&r, "-o", proxy("login-banner", extra, log), "-o", identity,
	       HOST, "true");
	CHECK_EQ(r.status, 0);
	has(r.err, "first line\n");
	has(r.err, "second line\n");
	CHECK(!strstr(r.err, "\\x0d"));
	CHECK_EQ(r.status, 0);

	/* A key sshd does not list; one with a passphrase; one open. */
	make_key("wrong_key", "", 0600, wrong, sizeof(wrong));
	MACSSH(&r, "-o", proxy("login-wrong", NULL, log), "-o", wrong, HOST);
	CHECK_EQ(r.status, 255);
	has(r.err, ": permission denied for ");
	has(r.err, "with 1 key tried");

	/* One key asked about, no more. */
	read_log(log, known_line, sizeof(known_line));
	CHECK_EQ(count(known_line, "publickey test pkalg"), 1);

	/* The second key taken, each signed with its own. */
	MACSSH(&r, "-o", proxy("login-second", NULL, log), "-o", wrong, "-o",
	       identity, HOST, "true");
	CHECK_EQ(r.status, 0);

	/* Taken, but the server wants a second key. */
	MACSSH(&r, "-o", proxy("login-partial",
			       "AuthenticationMethods publickey,publickey\n",
			       log), "-o", identity, HOST);
	CHECK_EQ(r.status, 255);
	has(r.err, "the key was taken, but more is wanted: publickey");
	make_key("enc_key", "secret", 0600, enc, sizeof(enc));
	MACSSH(&r, "-o", proxy("login-enc", NULL, log), "-o", enc, HOST);
	CHECK_EQ(r.status, 255);
	has(r.err, "has a passphrase: add it to ssh-agent with ssh-add");
	has(r.err, "no ssh-mldsa44-ed25519 key to log in with");
	make_key("open_key", "", 0644, open_key, sizeof(open_key));
	MACSSH(&r, "-o", proxy("login-open", NULL, log), "-o", open_key,
	       HOST);
	CHECK_EQ(r.status, 255);
	has(r.err, "may be read by others, so it is not used");

	/* The agent's key, with no file. */
	snprintf(sock, sizeof(sock), "%s/login-agent.sock", run_dir);
	unlink(sock);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		if (!freopen("/dev/null", "w", stdout) ||
		    !freopen("/dev/null", "w", stderr))
			_exit(EXIT_FAILURE);

		/* Keys added with -c are then never confirmed. */
		setenv("SSH_ASKPASS", "/bin/false", 1);
		setenv("SSH_ASKPASS_REQUIRE", "force", 1);
		execl(agent_bin, "ssh-agent", "-D", "-a", sock, (char *)NULL);
		_exit(EXIT_FAILURE);
	}

	snprintf(cmd, sizeof(cmd), "SSH_AUTH_SOCK=%s %s/" OPENSSH
		 "/ssh-add -q %s/keys/user_mldsa 2>/dev/null", sock, dir, dir);

	/* Its socket is there before it listens: try until it answers. */
	for (int waited = 0; waited < WAIT_MS && (err = system(cmd)) &&
	     !has_ended(pid); waited += AGENT_STEP_MS)
		usleep(AGENT_STEP_MS * 1000);

	CHECK_EQ(err, 0);
	snprintf(sock_env, sizeof(sock_env), "SSH_AUTH_SOCK=%s", sock);
	envp[2] = sock_env;
	MACSSH(&r, "-o", proxy("login-agent", NULL, log), "-o",
	       "IdentityFile /nonexistent", HOST, "true");
	CHECK_EQ(r.status, 0);

	/* The same key, which the agent now refuses to sign with. */
	snprintf(cmd, sizeof(cmd), "SSH_AUTH_SOCK=%s %s/" OPENSSH
		 "/ssh-add -q -D 2>/dev/null && SSH_AUTH_SOCK=%s %s/" OPENSSH
		 "/ssh-add -q -c %s/keys/user_mldsa 2>/dev/null", sock, dir,
		 sock, dir, dir);
	CHECK_EQ(system(cmd), 0);
	MACSSH(&r, "-o", proxy("login-agent-refuses", NULL, log), "-o",
	       "IdentityFile /nonexistent", HOST, "true");
	envp[2] = NULL;
	CHECK_EQ(r.status, 255);
	has(r.err, "the agent did not sign with SHA256:");
	has(r.err, ": refused\n");
	has(r.err, "permission denied for");
	kill(pid, SIGTERM);
	CHECK_EQ(waitpid(pid, NULL, 0), pid);

	/* No public keys at all. */
	MACSSH(&r, "-o", proxy("login-nopk", "PubkeyAuthentication no\n",
			       log), "-o", identity, HOST);
	CHECK_EQ(r.status, 255);
	has(r.err, "takes no public keys, only: ");
}

TEST(session)
{
	char path[2 * PATH_SIZE], log[PATH_SIZE];
	char var[] = "MACSSH_TEST=sent along";
	static char sshd_log[OUT_MAX];
	struct result r;
	FILE *f;

	/* Output, errors and the exit status. */
	MACSSH(&r, "-o", proxy("session", "AcceptEnv MACSSH_TEST\n", log),
	       "-o", identity, HOST, "echo out; echo err >&2; exit 3");
	CHECK_EQ(r.status, 3);
	CHECK(!strcmp(r.out, "out\n"));
	has(r.err, "err\n");

	/* sshd was told that this is the only session. */
	read_log(log, sshd_log, sizeof(sshd_log));
	CHECK_EQ(count(sshd_log, "rtype no-more-sessions@openssh.com "
		       "want_reply 0"), 1);

	/* stdin, and nothing more than it. */
	snprintf(path, sizeof(path), "%s/stdin", run_dir);
	f = fopen(path, "w");
	CHECK(f && fputs("hello\nthere\n", f) >= 0);

	if (f)
		fclose(f);

	stdin_path = path;
	MACSSH(&r, "-o", proxy("session", NULL, log), "-o", identity, HOST,
	       "cat; echo done");
	stdin_path = NULL;
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "hello\nthere\ndone\n"));

	/* A variable SendEnv names, which sshd takes. */
	envp[2] = var;
	MACSSH(&r, "-o", proxy("session", "AcceptEnv MACSSH_TEST\n", log),
	       "-o", identity, "-o", "SendEnv MACSSH_*", HOST,
	       "echo \"$MACSSH_TEST\"");
	envp[2] = NULL;
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "sent along\n"));

	/* Ended by a signal. */
	MACSSH(&r, "-o", proxy("session", NULL, log), "-o", identity, HOST,
	       "kill -TERM $$");
	CHECK_EQ(r.status, 255);
	has(r.err, "the command was ended by signal TERM");

	/* -tt asks for a pty without a terminal here; -t does not. */
	MACSSH(&r, "-o", proxy("session", NULL, log), "-o", identity, "-tt",
	       HOST, "tty");
	CHECK_EQ(r.status, 0);
	has(r.out, "/dev/");
	MACSSH(&r, "-o", proxy("session", NULL, log), "-o", identity, "-t",
	       HOST, "tty");
	CHECK_EQ(r.status, 1);
	has(r.out, "not a tty");
	has(r.err, "no pty is asked for, as stdin is not a terminal");

	/* A shell on a pty: its terminal, and its exit. */
	pty_input = "tty | sed s/^/tty-is-/; exit 7\n";
	MACSSH_PTY(&r, NULL, "-o", proxy("session-pty", NULL, log), "-o",
		   identity, HOST);
	pty_input = NULL;
	CHECK_EQ(r.status, 7);
	has(r.out, "tty-is-/dev/");
}

/*
 * The pty starts with the modes our terminal had before macssh made it
 * raw, as OpenSSH sends them: else ^C is no signal there, nothing is
 * echoed and lines end without CR.
 */
TEST(pty_modes)
{
	static const char *const want[] = {
		"mode:isig\r\n", "mode:icanon\r\n", "mode:echo\r\n",
		"mode:opost\r\n",
	};
	char log[PATH_SIZE];
	struct result r;

	pty_input = "stty -a | tr ' ' '\\n' | grep -x -e -isig -e isig "
		    "-e -icanon -e icanon -e -echo -e echo -e -opost "
		    "-e opost | sed s/^/mode:/; exit 0\n";
	MACSSH_PTY(&r, NULL, "-q", "-o", proxy("pty-modes", NULL, log), "-o",
		   identity, "-t", HOST);
	pty_input = NULL;
	CHECK_EQ(r.status, 0);

	for (size_t i = 0; i < ARRAY_SIZE(want); i++)
		has(r.out, want[i]);

	CHECK(!strstr(r.out, "mode:-"));
}

/* sha256sum's output for what @cmd writes: its first 64 characters. */
static void digest(const char *cmd, char *out)
{
	FILE *p = popen(cmd, "r");
	size_t n = 0;

	CHECK(p);

	if (p) {
		n = fread(out, 1, 64, p);
		pclose(p);
	}

	out[n] = '\0';
}

/* How many lines of the file @path have @what, which may be many. */
static int grep_count(const char *path, const char *what)
{
	char cmd[4 * PATH_SIZE];
	int n = -1;
	FILE *p;

	snprintf(cmd, sizeof(cmd), "grep -c -F '%s' %s", what, path);
	p = popen(cmd, "r");
	CHECK(p);

	if (p) {
		CHECK_EQ(fscanf(p, "%d", &n), 1);
		pclose(p);
	}

	return n;
}

/*
 * 1.1 GiB each way, with sshd rekeying every 64 MiB, then once more
 * without: past 1 GiB we rekey ourselves, which sshd's log shows.
 */
TEST(bulk)
{
	char big[2 * PATH_SIZE], cmd[8 * PATH_SIZE], log[PATH_SIZE];
	char want[65], got[65];
	const char *p;

	snprintf(big, sizeof(big), "%s/big", run_dir);
	snprintf(cmd, sizeof(cmd), "test -s %s || head -c 1153433600 "
		 "/dev/urandom >%s", big, big);
	CHECK_EQ(system(cmd), 0);
	snprintf(cmd, sizeof(cmd), "sha256sum <%s", big);
	digest(cmd, want);
	p = proxy("bulk", "RekeyLimit 64M\n", log);
	snprintf(cmd, sizeof(cmd), "%s %s -q -F none -o 'GlobalKnownHostsFile "
		 "none' -o '%s' -o '%s' " HOST " sha256sum <%s", home,
		 macssh_path, identity, p, big);
	digest(cmd, got);
	CHECK(!strcmp(got, want));
	snprintf(cmd, sizeof(cmd), "%s %s -q -F none -o 'GlobalKnownHostsFile "
		 "none' -o '%s' -o '%s' " HOST " 'cat %s' | sha256sum", home,
		 macssh_path, identity, p, big);
	digest(cmd, got);
	CHECK(!strcmp(got, want));

	p = proxy("bulk-ours", NULL, log);
	snprintf(cmd, sizeof(cmd), "%s %s -q -F none -o 'GlobalKnownHostsFile "
		 "none' -o '%s' -o '%s' " HOST " sha256sum <%s", home,
		 macssh_path, identity, p, big);
	digest(cmd, got);
	CHECK(!strcmp(got, want));
	CHECK_EQ(grep_count(log, "SSH2_MSG_KEXINIT received"), 2);
}

/* How many lines of known_hosts have @what. */
static int known_count(const char *what)
{
	static char text[OUT_MAX];

	read_file(known, text, sizeof(text));

	return count(text, what);
}

/* A second ML-DSA host key, at @path, and its line for known_hosts. */
static void make_second_key(char *path, size_t size, char *line,
			    size_t line_size)
{
	char cmd[6 * PATH_SIZE];

	snprintf(path, size, "%s/host_mldsa2", run_dir);
	snprintf(cmd, sizeof(cmd), "test -s %s || %s -q -t mldsa44-ed25519 "
		 "-N '' -f %s", path, keygen, path);
	CHECK_EQ(system(cmd), 0);
	snprintf(cmd, sizeof(cmd), "%s.pub", path);
	key_line(cmd, line, line_size);
}

/*
 * UpdateHostKeys: sshd lists a second ML-DSA key, which is learned
 * once proved; with only that key left, the old line goes. The Ed25519
 * line OpenSSH keeps for the host stays; known_hosts.old is kept.
 */
TEST(update_host_keys)
{
	char key2[2 * PATH_SIZE], cmd[6 * PATH_SIZE], keys[6 * PATH_SIZE];
	static char line2[OUT_MAX], ed_line[OUT_MAX], text[3 * OUT_MAX];
	char extra[3 * PATH_SIZE], log[PATH_SIZE];
	static char before[3 * OUT_MAX];
	struct result r;

	make_second_key(key2, sizeof(key2), line2, sizeof(line2));
	snprintf(cmd, sizeof(cmd), "%s/keys/host_ed25519.pub", dir);
	key_line(cmd, ed_line, sizeof(ed_line));
	snprintf(extra, sizeof(extra), "HostKey %s\n", key2);

	snprintf(text, sizeof(text), "%s\n%s\n", host_line, ed_line);
	put_known(text);
	MACSSH(&r, "-o", proxy("update", extra, log), "-o", identity, HOST,
	       "true");
	CHECK_EQ(r.status, 0);
	has(r.err, "which " HOST " proved it has");
	CHECK_EQ(grep_count(log, "hostkeys-prove-00@openssh.com"), 1);
	CHECK_EQ(known_count(host_line), 1);
	CHECK_EQ(known_count(line2), 1);
	CHECK_EQ(known_count(ed_line), 1);

	/* All known now: nothing is asked or changed. */
	read_file(known, before, sizeof(before));
	MACSSH(&r, "-o", proxy("update-again", extra, log), "-o", identity,
	       HOST, "true");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(grep_count(log, "hostkeys-prove-00@openssh.com"), 0);
	read_file(known, text, sizeof(text));
	CHECK(!strcmp(text, before));

	/* The old key retired: its line goes, the others stay. */
	snprintf(keys, sizeof(keys), "HostKey %s\n"
		 "HostKey %s/keys/host_ed25519\n", key2, dir);
	host_keys = keys;
	MACSSH(&r, "-o", proxy("update-rotated", NULL, log), "-o", identity,
	       HOST, "true");
	host_keys = NULL;
	CHECK_EQ(r.status, 0);
	has(r.err, "which " HOST " no longer has");
	CHECK_EQ(known_count(host_line), 0);
	CHECK_EQ(known_count(line2), 1);
	CHECK_EQ(known_count(ed_line), 1);
	snprintf(cmd, sizeof(cmd), "%s.old", known);
	read_file(cmd, text, sizeof(text));
	CHECK(!strcmp(text, before));

	/* UpdateHostKeys no: as it was. */
	snprintf(text, sizeof(text), "%s\n", host_line);
	put_known(text);
	MACSSH(&r, "-o", proxy("update-no", extra, log), "-o", identity, "-o",
	       "UpdateHostKeys no", HOST, "true");
	CHECK_EQ(r.status, 0);
	read_file(known, before, sizeof(before));
	CHECK(!strcmp(text, before));

	/* Hashed, as ssh-keygen -H hashes it: the new line is too. */
	snprintf(cmd, sizeof(cmd), "%s -q -H -f %s >/dev/null 2>&1", keygen,
		 known);
	CHECK_EQ(system(cmd), 0);
	MACSSH(&r, "-o", proxy("update-hashed", extra, log), "-o", identity,
	       "-o", "HashKnownHosts yes", HOST, "true");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(known_count("|1|"), 2);
	CHECK_EQ(known_count(HOST), 0);
	snprintf(cmd, sizeof(cmd), "test \"$(%s -F %s -f %s | grep -c "
		 "'^|1|')\" = 2", keygen, HOST, known);
	CHECK_EQ(system(cmd), 0);
}

/*
 * ServerAliveInterval 1 while the command sleeps: sshd gets keepalives
 * and answers them, and the session ends as the command does.
 */
TEST(keepalive)
{
	char log[PATH_SIZE];
	struct result r;

	MACSSH(&r, "-o", proxy("keepalive", NULL, log), "-o", identity, "-o",
	       "ServerAliveInterval 1", HOST, "sleep 3; echo done");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "done\n"));
	CHECK(grep_count(log, "rtype keepalive@openssh.com want_reply 1") >=
	      2);
}

/*
 * Read what is shown on @master until it has shown @what, or until
 * @pid has ended if @what is NULL: whether it did, in WAIT_MS.
 */
static bool shown(int master, pid_t pid, const char *what, int *status)
{
	char text[OUT_MAX];
	size_t n = 0;

	for (int waited = 0; waited < WAIT_MS; waited += POLL_MS) {
		struct pollfd p = { .fd = master, .events = POLLIN };
		ssize_t got;

		if (!what && waitpid(pid, status, WNOHANG) == pid)
			return true;

		if (poll(&p, 1, POLL_MS) != 1)
			continue;

		got = read(master, text + n, sizeof(text) - 1 - n);
		if (got <= 0)
			continue;

		n += got;
		text[n] = '\0';

		if (what && strstr(text, what))
			return true;

		/* Only the end is looked for: keep room. */
		if (n == sizeof(text) - 1)
			n = 0;
	}

	return false;
}

/*
 * stdin, stdout and stderr on one terminal, which is ours too: macssh
 * leaves it blocking, as others use it, raw only with a pty (-t), and
 * at the end as it found it.
 */
TEST(terminal)
{
	static const char *const modes[] = { "-T", "-t" };
	char log[PATH_SIZE];

	for (size_t i = 0; i < ARRAY_SIZE(modes); i++) {
		const char *p = proxy("terminal", NULL, log);
		struct termios before, during, after;
		int master, slave, flags, status = 0;
		bool raw = !strcmp(modes[i], "-t");
		char *argv[ARGS_MAX];
		pid_t pid;

		make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o",
			  identity, modes[i], HOST, "echo started; sleep 1",
			  NULL });
		CHECK_EQ(openpty(&master, &slave, NULL, NULL, NULL), 0);
		CHECK_EQ(tcgetattr(slave, &before), 0);
		fflush(stderr);
		pid = fork();
		CHECK(pid >= 0);

		if (!pid) {
			close(master);

			if (login_tty(dup(slave)))
				_exit(EXIT_FAILURE);

			signal(SIGPIPE, SIG_DFL);
			execve(macssh_path, argv, envp);
			_exit(EXIT_FAILURE);
		}

		/* The command runs: macssh is in its session. */
		CHECK(shown(master, pid, "started", NULL));
		flags = fcntl(slave, F_GETFL);
		CHECK(flags >= 0 && !(flags & O_NONBLOCK));
		CHECK_EQ(tcgetattr(slave, &during), 0);
		CHECK_EQ(!(during.c_lflag & (ICANON | ECHO)), raw);

		if (!shown(master, pid, NULL, &status)) {
			kill(pid, SIGKILL);
			waitpid(pid, &status, 0);
		}

		CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
		flags = fcntl(slave, F_GETFL);
		CHECK(flags >= 0 && !(flags & O_NONBLOCK));
		CHECK_EQ(tcgetattr(slave, &after), 0);
		CHECK_EQ(after.c_iflag, before.c_iflag);
		CHECK_EQ(after.c_oflag, before.c_oflag);
		CHECK_EQ(after.c_lflag, before.c_lflag);
		CHECK(!memcmp(after.c_cc, before.c_cc, sizeof(after.c_cc)));
		close(slave);
		close(master);
	}
}

/*
 * The server's pty takes our terminal's size in characters and in
 * pixels, at the start and after a resize, as TIOCGWINSZ gives it.
 */
TEST(pixels)
{
	int master, slave, status = 0;
	struct winsize ws = {
		.ws_row = 24, .ws_col = 80, .ws_xpixel = 640, .ws_ypixel = 384,
	};
	char *argv[ARGS_MAX];
	char log[PATH_SIZE];
	const char *p;
	pid_t pid;

	p = proxy("pixels", NULL, log);
	make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o", identity,
		  "-t", HOST, "python3 -c 'import fcntl, struct, sys, termios\n"
		  "def size():\n"
		  "    w = fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8))\n"
		  "    print(\"size=%d,%d,%d,%d\" % struct.unpack(\"4H\", w),"
		  " flush=True)\n"
		  "size()\nsys.stdin.readline()\nsize()'", NULL });
	CHECK_EQ(openpty(&master, &slave, NULL, NULL, &ws), 0);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		close(master);

		if (login_tty(slave))
			_exit(EXIT_FAILURE);

		signal(SIGPIPE, SIG_DFL);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	close(slave);
	CHECK(shown(master, pid, "size=24,80,640,384", NULL));
	ws = (struct winsize){ 30, 100, 1000, 600 };
	CHECK_EQ(ioctl(master, TIOCSWINSZ, &ws), 0);

	/* The resize goes before what is typed after it. */
	usleep(POLL_MS * 1000);
	CHECK_EQ(write(master, "\n", 1), 1);
	CHECK(shown(master, pid, "size=30,100,1000,600", NULL));

	if (!shown(master, pid, NULL, &status)) {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	}

	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	close(master);
}

/*
 * The terminal resized all the time while sshd renews keys every 32
 * KiB: window-change, sent during an exchange, must wait for its end
 * (RFC 4253 section 7.1), or sshd ends the connection.
 */
TEST(resize_rekey)
{
	struct winsize ws = { .ws_row = 24, .ws_col = 80 };
	int master, slave, status = 0, resizes = 0;
	char log[PATH_SIZE], buf[OUT_MAX];
	char *argv[ARGS_MAX];
	bool ended = false;
	const char *p;
	pid_t pid;

	p = proxy("resize", "RekeyLimit 32K\n", log);
	make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o", identity,
		  "-tt", HOST, "yes | head -c 3000000", NULL });
	CHECK_EQ(openpty(&master, &slave, NULL, NULL, &ws), 0);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		close(master);

		if (login_tty(slave))
			_exit(EXIT_FAILURE);

		signal(SIGPIPE, SIG_DFL);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	close(slave);

	for (int waited = 0; !ended && waited < 2 * WAIT_MS;) {
		struct pollfd pf = { .fd = master, .events = POLLIN };

		ws.ws_col = ws.ws_col == 80 ? 81 : 80;

		if (!ioctl(master, TIOCSWINSZ, &ws))
			resizes++;

		if (poll(&pf, 1, 1) == 1)
			CHECK(read(master, buf, sizeof(buf)) >= 0 ||
			      errno == EIO);
		else
			waited++;

		ended = waitpid(pid, &status, WNOHANG) == pid;
	}

	if (!ended) {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	}

	close(master);
	CHECK(ended && WIFEXITED(status) && !WEXITSTATUS(status));
	CHECK_EQ(grep_count(log, "non-transport message"), 0);

	/* It did happen: many exchanges, many resizes taken. */
	CHECK(grep_count(log, "SSH2_MSG_KEXINIT received") > 10);
	CHECK(grep_count(log, "window-change") > 10);
	CHECK(resizes > 100);
}

/*
 * Descriptors that are not terminals, which we share with macssh: one
 * that was blocking is blocking again after, one that was not stays so.
 */
TEST(descriptors)
{
	char path[2 * PATH_SIZE], text[OUT_MAX], log[PATH_SIZE];
	const char *p = proxy("descriptors", NULL, log);
	int in, out, status = 0;
	char *argv[ARGS_MAX];
	pid_t pid;

	snprintf(path, sizeof(path), "%s/descriptors.out", run_dir);
	make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o", identity,
		  HOST, "cat; echo ok", NULL });
	in = open("/dev/null", O_RDONLY);
	out = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NONBLOCK, 0600);
	CHECK(in >= 0 && out >= 0);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		signal(SIGPIPE, SIG_DFL);
		dup2(in, STDIN_FILENO);
		dup2(out, STDOUT_FILENO);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	CHECK(!(fcntl(in, F_GETFL) & O_NONBLOCK));
	CHECK(fcntl(out, F_GETFL) & O_NONBLOCK);
	read_file(path, text, sizeof(text));
	CHECK(!strcmp(text, "ok\n"));
	close(in);
	close(out);
}

/*
 * Ended by a signal mid-session, without a pty: the pipe it reads,
 * which we share, is blocking again, and the signal is what ended it.
 */
TEST(fatal_signal)
{
	int in[PIPE_ENDS], out[PIPE_ENDS], status = 0, flags;
	char *argv[ARGS_MAX], buf[OUT_MAX], log[PATH_SIZE];
	const char *p = proxy("fatal-signal", NULL, log);
	ssize_t n;
	pid_t pid;

	make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o", identity,
		  HOST, "echo started; sleep 10", NULL });
	CHECK(!pipe(in) && !pipe(out));
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		signal(SIGPIPE, SIG_DFL);
		dup2(in[PIPE_READ], STDIN_FILENO);
		dup2(out[PIPE_WRITE], STDOUT_FILENO);
		close(out[PIPE_READ]);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	close(out[PIPE_WRITE]);
	CHECK(read(out[PIPE_READ], buf, sizeof(buf)) > 0);
	CHECK_EQ(kill(pid, SIGTERM), 0);
	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
	flags = fcntl(in[PIPE_READ], F_GETFL);
	CHECK(flags >= 0 && !(flags & O_NONBLOCK));
	close(in[PIPE_READ]);
	close(in[PIPE_WRITE]);
	close(out[PIPE_READ]);

	/* One our caller ignores, as nohup ignores SIGHUP, stays so. */
	make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o", identity,
		  HOST, "echo started; sleep 1; echo done", NULL });
	CHECK(!pipe(out));
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		signal(SIGPIPE, SIG_DFL);
		signal(SIGHUP, SIG_IGN);
		dup2(out[PIPE_WRITE], STDOUT_FILENO);
		close(out[PIPE_READ]);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	close(out[PIPE_WRITE]);
	CHECK(read(out[PIPE_READ], buf, sizeof(buf)) > 0);
	CHECK_EQ(kill(pid, SIGHUP), 0);
	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	n = read(out[PIPE_READ], buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = '\0';
	CHECK(strstr(buf, "done"));
	close(out[PIPE_READ]);
}

/*
 * stderr closed, and stdin too: what macssh opens must not take their
 * place, or its messages would go into the connection.
 */
TEST(closed_fds)
{
	char log[PATH_SIZE];
	struct result r;

	closed_err = true;

	for (int i = 0; i < 2; i++) {
		closed_in = i;
		MACSSH(&r, "-v", "-o", proxy("closed-fds", NULL, log), "-o",
		       identity, HOST, "echo ok");
		CHECK_EQ(r.status, 0);
		CHECK(!strcmp(r.out, "ok\n"));
	}

	closed_err = false;
	closed_in = false;
}

/* Its reader gone, the command is ended, and nothing is said of it. */
TEST(reader_gone)
{
	char *argv[ARGS_MAX], buf[OUT_MAX], log[PATH_SIZE];
	int fds[2], status = 0;
	FILE *err = tmpfile();
	bool ended = false;
	const char *p;
	pid_t pid;

	p = proxy("reader-gone", NULL, log);
	make_argv(argv, (const char *const[]){ "-q", "-o", p, "-o", identity,
		  HOST, "yes", NULL });
	CHECK(err && !pipe(fds));
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		int in = open("/dev/null", O_RDONLY);

		signal(SIGPIPE, SIG_DFL);
		dup2(in, STDIN_FILENO);
		dup2(fds[1], STDOUT_FILENO);
		dup2(fileno(err), STDERR_FILENO);
		close(fds[0]);
		execve(macssh_path, argv, envp);
		_exit(EXIT_FAILURE);
	}

	close(fds[1]);
	CHECK(read(fds[0], buf, sizeof(buf)) > 0);
	close(fds[0]);

	for (int waited = 0; !ended && waited < WAIT_MS; waited += POLL_MS) {
		ended = waitpid(pid, &status, WNOHANG) == pid;
		if (!ended)
			poll(NULL, 0, POLL_MS);
	}

	if (!ended) {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	}

	CHECK(ended && WIFEXITED(status));
	CHECK_EQ(WEXITSTATUS(status), 255);
	slurp(err, buf);
	CHECK(!strcmp(buf, ""));
}

/* A listener on @addr which runs @cmd on each connection, until killed. */
static pid_t serve(struct sockaddr *addr, socklen_t *len, const char *cmd)
{
	int fd = socket(addr->sa_family, SOCK_STREAM, 0);
	pid_t pid;

	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, addr, *len), 0);
	CHECK_EQ(listen(fd, SOMAXCONN), 0);
	CHECK_EQ(getsockname(fd, addr, len), 0);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		signal(SIGCHLD, SIG_IGN);

		for (;;) {
			int s = accept(fd, NULL, NULL);

			if (s < 0)
				_exit(EXIT_FAILURE);

			if (!fork()) {
				signal(SIGCHLD, SIG_DFL);
				dup2(s, STDIN_FILENO);
				dup2(s, STDOUT_FILENO);
				close(s);
				close(fd);
				execl("/bin/sh", "sh", "-c", cmd, NULL);
				_exit(EXIT_FAILURE);
			}

			close(s);
		}
	}

	close(fd);

	return pid;
}

static pid_t serve_tcp(unsigned int *port, const char *cmd)
{
	struct sockaddr_in a = { .sin_family = AF_INET };
	socklen_t len = sizeof(a);
	pid_t pid;

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	pid = serve((struct sockaddr *)&a, &len, cmd);
	*port = ntohs(a.sin_port);

	return pid;
}

static void stop_serving(pid_t pid)
{
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
}

/* What -W passes on, and that sshd saw no session. */
TEST(stdio_forward)
{
	char log[PATH_SIZE], to[PATH_SIZE], path[2 * PATH_SIZE];
	struct sockaddr_un un = { .sun_family = AF_UNIX };
	static char sshd_log[OUT_MAX];
	socklen_t len = sizeof(un);
	unsigned int port;
	struct result r;
	pid_t pid;
	FILE *f;

	line_with_newline(sshd_log, sizeof(sshd_log));
	put_known(sshd_log);

	/* What reads to the end of our input, and answers then. */
	snprintf(path, sizeof(path), "%s/upload", run_dir);
	f = fopen(path, "w");
	CHECK(f && !ftruncate(fileno(f), 3000000));

	if (f)
		fclose(f);

	stdin_path = path;
	pid = serve_tcp(&port, "wc -c");
	snprintf(to, sizeof(to), "localhost:%u", port);
	MACSSH(&r, "-o", proxy("stdio", "RekeyLimit 256K\n", log), "-o",
	       identity, "-o", "RequestTTY force", "-W", to, HOST);
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "3000000\n"));
	read_log(log, sshd_log, sizeof(sshd_log));
	snprintf(to, sizeof(to), "originator 127.0.0.1 port 65535, target "
		 "localhost port %u", port);
	has(sshd_log, to);
	has(sshd_log, "rtype no-more-sessions@openssh.com want_reply 0");
	CHECK_EQ(count(sshd_log, "ctype session"), 0);
	stop_serving(pid);

	/* Nobody listens there any more. */
	snprintf(to, sizeof(to), "127.0.0.1:%u", port);
	MACSSH(&r, "-o", proxy("stdio-refused", NULL, log), "-o", identity,
	       "-W", to, HOST);
	CHECK_EQ(r.status, 255);
	snprintf(to, sizeof(to), "%s would not connect to 127.0.0.1 port %u: ",
		 HOST, port);
	has(r.err, to);

	/* A Unix socket. */
	CHECK((size_t)snprintf(un.sun_path, sizeof(un.sun_path),
			       "%s/stdio.sock", run_dir) <
	      sizeof(un.sun_path));
	unlink(un.sun_path);
	pid = serve((struct sockaddr *)&un, &len, "wc -c");
	MACSSH(&r, "-o", proxy("stdio-unix", NULL, log), "-o", identity,
	       "-W", un.sun_path, HOST);
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "3000000\n"));
	stop_serving(pid);
	unlink(un.sun_path);
	stdin_path = NULL;
}

/*
 * -W as a ProxyCommand: the server is a jump host. The argument is
 * written as in the manual, in quotes, or the shell would put the name
 * of a file here that the brackets match in its place.
 */
TEST(jump_by_command)
{
	char log[PATH_SIZE], first[3 * PATH_SIZE], cmd[8 * PATH_SIZE];
	char port_opt[32], match[32];
	unsigned int port;
	const char *sshd;
	struct result r;
	pid_t pid;
	int fd;

	put_known("");

	/* The far sshd, as a server for each connection to it. */
	sshd = proxy("stdio-far", NULL, log) + strlen("ProxyCommand ");
	pid = serve_tcp(&port, sshd);
	snprintf(first, sizeof(first), "%s", proxy("stdio-jump", NULL, log));
	snprintf(cmd, sizeof(cmd), "ProxyCommand %s -F none -o "
		 "'GlobalKnownHostsFile none' -o 'StrictHostKeyChecking "
		 "accept-new' -o '%s' -o '%s' -W \"[%%h]:%%p\" jump-host",
		 macssh_path, first, identity);
	snprintf(port_opt, sizeof(port_opt), "%u", port);
	snprintf(match, sizeof(match), "1:%u", port);
	fd = open(match, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	CHECK(fd >= 0);
	close(fd);
	MACSSH(&r, "-o", cmd, "-o", "StrictHostKeyChecking accept-new", "-o",
	       identity, "-p", port_opt, "-o", "HostName 127.0.0.1", "-o",
	       "ConnectTimeout 30", HOST, "echo through; exit 3");
	unlink(match);
	CHECK_EQ(r.status, 3);
	CHECK(!strcmp(r.out, "through\n"));
	has(r.err, "jump-host");
	stop_serving(pid);
}

/* The sshd's a jump test goes through, each with its log. */
enum { JUMP_FIRST, JUMP_SECOND, JUMP_FAR, JUMP_SERVERS };

struct jumps {
	pid_t pid[JUMP_SERVERS];
	unsigned int port[JUMP_SERVERS];
	char log[JUMP_SERVERS][PATH_SIZE];
	char cfg[PATH_SIZE], far_port[32];
};

/*
 * Start the servers, and write a configuration for them: first, second
 * and far are their names, whose real one is an address.
 */
static void start_jumps(struct jumps *j, const char *extra)
{
	static const char *const names[] = { "first", "second", "far" };
	FILE *f;

	snprintf(j->cfg, sizeof(j->cfg), "%s/jumps.cfg", run_dir);
	f = fopen(j->cfg, "w");
	CHECK(f);

	if (!f)
		exit(EXIT_FAILURE);

	fputs(extra, f);

	for (int i = 0; i < JUMP_SERVERS; i++) {
		const char *cmd;
		char name[32];

		snprintf(name, sizeof(name), "jump-%s", names[i]);
		cmd = proxy(name, NULL, j->log[i]) + strlen("ProxyCommand ");
		j->pid[i] = serve_tcp(&j->port[i], cmd);
		fprintf(f, "Host %s\n  HostName 127.0.0.1\n  Port %u\n",
			names[i], j->port[i]);
	}

	fprintf(f, "Host *\n  %s\n  StrictHostKeyChecking accept-new\n",
		identity);
	fclose(f);
	CHECK_EQ(chmod(j->cfg, 0600), 0);
	snprintf(j->far_port, sizeof(j->far_port), "%u", j->port[JUMP_FAR]);
}

static void stop_jumps(struct jumps *j)
{
	for (int i = 0; i < JUMP_SERVERS; i++)
		stop_serving(j->pid[i]);
}

/* OpenSSH's ssh -D: a proxy for SOCKS 4, 4A and 5 at @port. */
static pid_t start_socks(unsigned int *port)
{
	struct sockaddr_in a = { .sin_family = AF_INET };
	char cmd[8 * PATH_SIZE], log[PATH_SIZE];
	bool up = false;
	pid_t pid;

	/* A port that was free a moment ago. */
	stop_serving(serve_tcp(port, "false"));
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	a.sin_port = htons(*port);
	snprintf(cmd, sizeof(cmd), "exec %s/" OPENSSH "/ssh -F none -N -D "
		 "127.0.0.1:%u -o '%s' -o '%s' -o StrictHostKeyChecking=no "
		 "-o UserKnownHostsFile=/dev/null socks 2>%s/socks.err", dir,
		 *port, proxy("socks", NULL, log), identity, run_dir);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		execl("/bin/sh", "sh", "-c", cmd, NULL);
		_exit(EXIT_FAILURE);
	}

	for (int i = 0; !up && i < 500; i++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);

		up = !connect(fd, (struct sockaddr *)&a, sizeof(a));
		close(fd);

		if (!up)
			usleep(20000);
	}

	CHECK(up);

	return pid;
}

/*
 * An HTTP proxy that connects to an sshd for a CONNECT to @to, keeps
 * the request's lines in @log, and has another answer for others.
 */
static pid_t start_connect(unsigned int *port, const char *to, char *log)
{
	char path[PATH_SIZE], cmd[2 * PATH_SIZE], sshd_log[PATH_SIZE];
	FILE *f;

	snprintf(path, sizeof(path), "%s/connect.sh", run_dir);
	snprintf(log, PATH_SIZE, "%s/connect.log", run_dir);
	f = fopen(path, "w");
	CHECK(f);

	if (!f)
		exit(EXIT_FAILURE);

	fprintf(f,
		"cr=$(printf '\\r')\n"
		"while read -r line; do\n"
		"  line=${line%%\"$cr\"}\n"
		"  [ \"$line\" ] || break\n"
		"  echo \"$line\"\n"
		"done >%s\n"
		"if ! grep -q '^CONNECT %s HTTP/1.1$' %s; then\n"
		"  printf 'HTTP/1.1 403 Not there\\r\\n\\r\\n'\n"
		"  exit\n"
		"fi\n"
		"printf 'HTTP/1.1 200 OK\\r\\nVia: 1.1 sh\\r\\n\\r\\n'\n"
		"exec %s\n", log, to, log,
		proxy("connect", NULL, sshd_log) + strlen("ProxyCommand "));
	fclose(f);
	snprintf(cmd, sizeof(cmd), "exec sh %s", path);

	return serve_tcp(port, cmd);
}

/* A server says it was logged in to, and let a session through or not. */
static void check_jump_log(const char *path, bool session)
{
	static char log[OUT_MAX];

	read_log(path, log, sizeof(log));
	has(log, "Accepted publickey");
	CHECK_EQ(!!strstr(log, "Starting session"), session);
	CHECK_EQ(!!strstr(log, "direct-tcpip"), !session);
	CHECK_EQ(!!strstr(log, "no-more-sessions"), true);
}

/* Whether server @i of @j is one that macssh names on stderr. */
static int names(const struct result *r, const struct jumps *j, int i)
{
	char name[64];

	snprintf(name, sizeof(name), "[127.0.0.1]:%u: post-quantum: ",
		 j->port[i]);

	return count(r->err, name);
}

TEST(jump)
{
	static char big[OUT_MAX];
	char path[2 * PATH_SIZE];
	struct result r;
	struct jumps j;
	FILE *f;

	/* The far host is reached from the second, that from the first. */
	start_jumps(&j, "");
	put_known("");
	MACSSH(&r, "-F", j.cfg, "-J", "first,second", "far",
	       "echo through; exit 3");
	CHECK_EQ(r.status, 3);
	CHECK(!strcmp(r.out, "through\n"));
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 1);
	CHECK_EQ(names(&r, &j, JUMP_SECOND), 1);
	CHECK_EQ(names(&r, &j, JUMP_FAR), 1);
	check_jump_log(j.log[JUMP_FIRST], false);
	check_jump_log(j.log[JUMP_SECOND], false);
	check_jump_log(j.log[JUMP_FAR], true);

	/* Each was checked under its own name. */
	read_file(known, big, sizeof(big));

	for (int i = 0; i < JUMP_SERVERS; i++) {
		snprintf(path, sizeof(path), "[127.0.0.1]:%u ", j.port[i]);
		CHECK_EQ(count(big, path), 1);
	}

	/* Bulk both ways, and an end of input that arrives. */
	snprintf(path, sizeof(path), "%s/upload", run_dir);
	f = fopen(path, "w");
	CHECK(f && !ftruncate(fileno(f), 3000000));

	if (f)
		fclose(f);

	stdin_path = path;
	MACSSH(&r, "-q", "-F", j.cfg, "-J", "first,second", "far",
	       "cat | wc -c; head -c 50000 /dev/zero | tr '\\0' x");
	stdin_path = NULL;
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "3000000\nxxx", strlen("3000000\nxxx")));
	CHECK_EQ(strlen(r.out), strlen("3000000\n") + 50000);
	CHECK(!strcmp(r.err, ""));

	/* -W ends at the far one's server, which reaches the first. */
	snprintf(path, sizeof(path), "127.0.0.1:%u", j.port[JUMP_FIRST]);
	MACSSH(&r, "-q", "-F", j.cfg, "-J", "second", "-W", path, "far");
	CHECK_EQ(r.status, 0);
	has(r.out, "SSH-2.0-OpenSSH");

	/* On a terminal, as a person has it. */
	pty_input = "exit 4\n";
	MACSSH_PTY(&r, NULL, "-F", j.cfg, "-J", "first,second", "far");
	pty_input = NULL;
	CHECK_EQ(r.status, 4);

	/*
	 * A question for each new host, in order; the ways through the
	 * others stay open while the last one waits for its answer.
	 */
	put_known("");
	MACSSH_PTY(&r, "yes\n", "-F", j.cfg, "-J", "first,second", "-o",
		   "StrictHostKeyChecking ask", "far", "echo through");
	CHECK_EQ(r.status, 0);
	has(r.out, "through");
	CHECK_EQ(count(r.out, "yes/no"), 1);
	MACSSH_PTY(&r, "no\n", "-F", j.cfg, "-J", "first,second", "-o",
		   "StrictHostKeyChecking ask", "-o",
		   "UserKnownHostsFile /dev/null", "far", "echo through");
	CHECK_EQ(r.status, 1);
	CHECK(!strstr(r.out, "through"));
	stop_jumps(&j);
}

/* Through real SOCKS proxies, of each kind and with each address. */
TEST(socks)
{
	char log[PATH_SIZE], url[128], port[32], path[2 * PATH_SIZE];
	pid_t far_pid, socks_pid;
	unsigned int far, socks;
	static const struct {
		const char *kind, *host, *target;
	} cases[] = {
		{ "socks4://", "127.0.0.1", "127.0.0.1" },
		{ "socks4a://me@", "localhost", "localhost" },
		{ "socks5://", "127.0.0.1", "127.0.0.1" },
		{ "socks5h://me:secret@", "localhost", "localhost" },
	};
	struct result r;
	FILE *f;

	far_pid = serve_tcp(&far, proxy("socks-far", NULL, log) +
			    strlen("ProxyCommand "));
	socks_pid = start_socks(&socks);
	snprintf(port, sizeof(port), "%u", far);
	put_known("");

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		snprintf(url, sizeof(url), "ProxyURL %s127.0.0.1:%u",
			 cases[i].kind, socks);
		MACSSH(&r, "-o", identity, "-o", "StrictHostKeyChecking "
		       "accept-new", "-o", url, "-p", port, cases[i].host,
		       "echo through; exit 3");
		CHECK_EQ(r.status, 3);
		CHECK(!strcmp(r.out, "through\n"));

		/* The host is checked under its own name, not the proxy's. */
		snprintf(path, sizeof(path), "[%s]:%u: post-quantum: ",
			 cases[i].host, far);
		has(r.err, path);
	}

	/* The proxy was given the names, and the numbers as numbers. */
	snprintf(path, sizeof(path), "%s/socks.log", run_dir);
	CHECK_EQ(grep_count(path, "target 127.0.0.1 port "), 2);
	CHECK_EQ(grep_count(path, "target localhost port "), 2);

	/* Bulk both ways, and an end of input that arrives. */
	snprintf(path, sizeof(path), "%s/upload", run_dir);
	f = fopen(path, "w");
	CHECK(f && !ftruncate(fileno(f), 3000000));

	if (f)
		fclose(f);

	stdin_path = path;
	MACSSH(&r, "-q", "-o", identity, "-o", url, "-p", port, "localhost",
	       "cat | wc -c; head -c 50000 /dev/zero | tr '\\0' x");
	stdin_path = NULL;
	CHECK_EQ(r.status, 0);
	CHECK(!strncmp(r.out, "3000000\nxxx", strlen("3000000\nxxx")));
	CHECK_EQ(strlen(r.out), strlen("3000000\n") + 50000);

	/* An sshd is no proxy, and a port with nothing there neither. */
	snprintf(url, sizeof(url), "ProxyURL socks5://127.0.0.1:%u", far);
	MACSSH(&r, "-o", identity, "-o", url, "h", "true");
	CHECK_EQ(r.status, 255);
	has(r.err, "h: 127.0.0.1 port ");
	has(r.err, " is not a proxy of that kind");
	stop_serving(socks_pid);
	snprintf(url, sizeof(url), "ProxyURL socks5://127.0.0.1:%u", socks);
	MACSSH(&r, "-o", identity, "-o", url, "h", "true");
	CHECK_EQ(r.status, 255);
	has(r.err, "h: proxy 127.0.0.1 port ");
	has(r.err, ": Connection refused");
	stop_serving(far_pid);
}

/* Through an HTTP proxy, alone and as the way to a jump host. */
TEST(http_proxy)
{
	char log[PATH_SIZE], url[128], extra[512];
	unsigned int port;
	struct result r;
	struct jumps j;
	pid_t pid;

	pid = start_connect(&port, "far.example:22", log);
	put_known("");
	snprintf(url, sizeof(url), "ProxyURL http://127.0.0.1:%u", port);
	MACSSH(&r, "-o", identity, "-o", "StrictHostKeyChecking accept-new",
	       "-o", url, "far.example", "echo through");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "through\n"));
	has(r.err, "macssh: far.example: post-quantum: ");
	CHECK_EQ(grep_count(log, "Host: far.example:22"), 1);
	CHECK_EQ(grep_count(log, "Authorization"), 0);
	MACSSH(&r, "-o", identity, "-o", url, "other.example", "true");
	CHECK_EQ(r.status, 255);
	has(r.err, "other.example: the proxy did not connect us: 403 Not "
	    "there\n");

	/* The first jump host's own way is a proxy, with a login. */
	snprintf(extra, sizeof(extra), "Host behind\n  HostName far.example\n"
		 "  ProxyURL http://me:pass%%20word@127.0.0.1:%u\n", port);
	start_jumps(&j, extra);
	MACSSH(&r, "-F", j.cfg, "-J", "behind", "far", "echo through");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "through\n"));
	CHECK_EQ(names(&r, &j, JUMP_FAR), 1);

	/* printf me:pass\ word | base64 */
	CHECK_EQ(grep_count(log, "Proxy-Authorization: Basic "
			    "bWU6cGFzcyB3b3Jk"), 1);
	stop_jumps(&j);
	stop_serving(pid);
}

/* The ways a configuration names, and what each host takes from it. */
TEST(jump_config)
{
	char known_line[2 * PATH_SIZE], extra[4 * PATH_SIZE], at_first[64];
	char log[PATH_SIZE], cmd[2 * PATH_SIZE];
	unsigned int closed;
	struct result r;
	struct jumps j;

	/* A port that nothing listens on any more. */
	stop_serving(serve_tcp(&closed, "false"));

	/* far names second, whose own configuration names first. */
	snprintf(extra, sizeof(extra),
		 "Host far\n  ProxyJump second\n"
		 "Host second\n  ProxyJump first\n"
		 "Host first\n  ProxyJump none\n"
		 "Host lost\n  ProxyJump second\n"
		 "  HostName 127.0.0.2\n  Port %u\n"
		 "Host stuck\n  ProxyJump first,lost\n"
		 "Host dying\n  ProxyCommand sh -c 'echo $$ >%s/dying; "
		 "exec %s'\n"
		 "  ServerAliveInterval 1\n  ServerAliveCountMax 1\n"
		 "Host circle\n  ProxyJump round\n"
		 "Host round\n  ProxyJump first,circle\n", closed, run_dir,
		 proxy("jump-dying", NULL, log) + strlen("ProxyCommand "));
	start_jumps(&j, extra);
	put_known("");
	MACSSH(&r, "-F", j.cfg, "far", "echo through");
	CHECK_EQ(r.status, 0);
	CHECK(!strcmp(r.out, "through\n"));
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 1);
	CHECK_EQ(names(&r, &j, JUMP_SECOND), 1);

	/* A host that others lead to is reached through them only. */
	MACSSH(&r, "-F", j.cfg, "-J", "first,second", "far", "echo through");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 1);

	/* A port and a user given with a jump host are for it alone. */
	snprintf(at_first, sizeof(at_first), "no-such-user@127.0.0.1:%u",
		 j.port[JUMP_FIRST]);
	MACSSH(&r, "-F", j.cfg, "-J", at_first, "far", "echo through");
	CHECK_EQ(r.status, 255);
	CHECK(!r.out[0]);
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 1);
	CHECK_EQ(names(&r, &j, JUMP_FAR), 0);
	has(r.err, "no-such-user");

	/* Not even the destination's own options are for the others. */
	MACSSH(&r, "-F", j.cfg, "-p", j.far_port, "-o",
	       "UserKnownHostsFile none", "-o", "StrictHostKeyChecking yes",
	       "far", "echo through");
	CHECK_EQ(r.status, 1);
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 1);
	CHECK_EQ(names(&r, &j, JUMP_SECOND), 1);
	CHECK_EQ(names(&r, &j, JUMP_FAR), 0);

	/* A jump host whose key has changed is refused by itself. */
	snprintf(known_line, sizeof(known_line),
		 "@revoked [127.0.0.1]:%u %s", j.port[JUMP_FIRST],
		 strchr(host_line, ' ') + 1);
	put_known(known_line);
	MACSSH(&r, "-F", j.cfg, "far", "echo through");
	CHECK_EQ(r.status, 1);
	CHECK(!r.out[0]);
	has(r.err, "revoked");
	CHECK_EQ(names(&r, &j, JUMP_SECOND), 0);

	/* A probe asks no jump host's question and writes nothing. */
	put_known("");
	MACSSH(&r, "-F", j.cfg, "--probe", "far");
	CHECK_EQ(r.status, 1);
	CHECK(!r.out[0]);
	MACSSH(&r, "-F", j.cfg, "far", "true");
	CHECK_EQ(r.status, 0);
	MACSSH(&r, "-F", j.cfg, "--probe", "far");
	CHECK_EQ(r.status, 0);
	has(r.out, "ssh-mldsa44-ed25519");

	/* What cannot be reached from a jump host is that one's to say. */
	MACSSH(&r, "-F", j.cfg, "lost", "echo through");
	CHECK_EQ(r.status, 255);
	CHECK_EQ(names(&r, &j, JUMP_SECOND), 1);
	has(r.err, "Connection refused");
	CHECK(grep_count(j.log[JUMP_SECOND], "target 127.0.0.2 port ") > 0);
	MACSSH(&r, "-F", j.cfg, "stuck", "echo through");
	CHECK_EQ(r.status, 255);
	CHECK(!r.out[0]);

	/* One that dies is named, and the host behind it not blamed. */
	snprintf(cmd, sizeof(cmd), "kill $(cat %s/dying); sleep 5",
		 run_dir);
	MACSSH(&r, "-F", j.cfg, "-J", "dying", "far", cmd);
	CHECK_EQ(r.status, 255);
	has(r.err, "error: dying closed the connection");
	has(r.err, ": the connection it ran through was lost");

	/*
	 * One that stops answering, with two hosts behind it: each has one
	 * line. Its sshd goes on in the end, to find that we have gone. It
	 * is found by its parent in /proc, as not every machine has a ps.
	 */
	snprintf(cmd, sizeof(cmd), "d=$(cat %s/dying); "
		 "p=$(grep -ls \"^PPid:.$d\\$\" /proc/[0-9]*/status | "
		 "cut -d/ -f3); kill -STOP $p || { echo not stopped >&2; "
		 "exit 1; }; (sleep 4; kill -CONT $p) >/dev/null 2>&1 & "
		 "sleep 5", run_dir);
	MACSSH(&r, "-F", j.cfg, "-J", "dying,second", "far", cmd);
	CHECK(!strstr(r.err, "not stopped"));
	CHECK_EQ(r.status, 255);
	CHECK_EQ(count(r.err, "error: dying did not answer for 2 s"), 1);
	CHECK_EQ(count(r.err, ": the connection it ran through was lost"), 2);
	CHECK_EQ(count(r.err, "error: "), 3);

	MACSSH(&r, "-F", j.cfg, "circle", "echo through");
	CHECK_EQ(r.status, 255);
	has(r.err, "the way there goes through itself");

	/* The same host by another name, port or user is no circle. */
	snprintf(at_first, sizeof(at_first), "127.0.0.1:%u,first",
		 j.port[JUMP_FIRST]);
	MACSSH(&r, "-F", j.cfg, "-J", at_first, "-p", j.far_port, "127.0.0.1",
	       "echo through");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 2);
	CHECK_EQ(names(&r, &j, JUMP_FAR), 1);
	MACSSH(&r, "-F", j.cfg, "-J", "no-such-user@first", "first", "true");
	CHECK_EQ(r.status, 255);
	CHECK_EQ(names(&r, &j, JUMP_FIRST), 1);
	stop_jumps(&j);
}

/* What a jump host is asked about, and what is learned of its keys. */
TEST(jump_host_keys)
{
	char key2[2 * PATH_SIZE], keys[6 * PATH_SIZE], first[64];
	static char line2[OUT_MAX], text[OUT_MAX];
	struct result r;
	struct jumps j;

	make_second_key(key2, sizeof(key2), line2, sizeof(line2));
	snprintf(keys, sizeof(keys), "HostKey %s/keys/host_mldsa\n"
		 "HostKey %s\n", dir, key2);
	host_keys = keys;
	start_jumps(&j, "Host 127.0.0.1\n  StrictHostKeyChecking ask\n");
	host_keys = NULL;
	snprintf(first, sizeof(first), "127.0.0.1:%u", j.port[JUMP_FIRST]);

	put_known("");
	MACSSH_PTY(&r, NULL, "-F", j.cfg, "-J", first, "--probe", "far");
	CHECK_EQ(r.status, 1);
	CHECK(!strstr(r.out, "yes/no"));
	read_file(known, text, sizeof(text));
	CHECK(!text[0]);

	/* Without --probe, its question comes before the far host's. */
	MACSSH_PTY(&r, "yes\n", "-F", j.cfg, "-J", first, "far",
		   "echo through");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(count(r.out, "yes/no"), 1);
	has(r.out, "through");

	/* A probe writes none of the keys that a jump host lists. */
	snprintf(text, sizeof(text), "[127.0.0.1]:%u%s\n", j.port[JUMP_FIRST],
		 strchr(host_line, ' '));
	put_known(text);
	MACSSH(&r, "-F", j.cfg, "-J", first, "--probe", "far");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(known_count(strchr(line2, ' ') + 1), 0);
	MACSSH(&r, "-F", j.cfg, "-J", first, "far", "true");
	CHECK_EQ(r.status, 0);
	CHECK_EQ(known_count(strchr(line2, ' ') + 1), 1);
	stop_jumps(&j);
}

TEST(probe)
{
	static char want[OUT_MAX];
	char log[PATH_SIZE];
	struct result r;

	put_known(NULL);
	MACSSH(&r, "-o", proxy("probe", NULL, log), "--probe", HOST);
	CHECK_EQ(r.status, 0);
	line_with_newline(want, sizeof(want));
	CHECK(!strcmp(r.out, want));
	CHECK(access(known, F_OK));
}

/* "HOST type base64" from sshd's host_mldsa.pub. */
static void make_host_line(void)
{
	char path[PATH_SIZE];

	snprintf(path, sizeof(path), "%s/keys/host_mldsa.pub", dir);
	key_line(path, host_line, sizeof(host_line));
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');
	char path[PATH_SIZE];

	if (argc != 2) {
		fputs("usage: interop_macssh DIR\n", stderr);
		return EXIT_FAILURE;
	}

	dir = argv[1];

	/* macssh is built in .. from here. */
	snprintf(macssh_path, sizeof(macssh_path), "%.*s../macssh",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	snprintf(keygen, sizeof(keygen), "%s/" OPENSSH "/ssh-keygen", dir);
	snprintf(agent_bin, sizeof(agent_bin), "%s/" OPENSSH "/ssh-agent",
		 dir);
	snprintf(identity, sizeof(identity), "IdentityFile %s/keys/user_mldsa",
		 dir);
	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	mkdir(run_dir, 0700);
	snprintf(path, sizeof(path), "%s/home", run_dir);
	mkdir(path, 0700);
	snprintf(home, sizeof(home), "HOME=%s", path);
	snprintf(path, sizeof(path), "%s/home/.ssh", run_dir);
	mkdir(path, 0700);
	snprintf(known, sizeof(known), "%s/known_hosts", path);
	signal(SIGPIPE, SIG_IGN);
	make_host_line();

	RUN(first_contact);
	RUN(accept_new);
	RUN(hashed);
	RUN(changed_and_revoked);
	RUN(refusals);
	RUN(stdio_forward);
	RUN(jump_by_command);
	RUN(jump);
	RUN(jump_config);
	RUN(socks);
	RUN(http_proxy);
	RUN(jump_host_keys);
	RUN(probe);
	RUN(login);
	RUN(session);
	RUN(pty_modes);
	RUN(bulk);
	RUN(keepalive);
	RUN(update_host_keys);
	RUN(terminal);
	RUN(pixels);
	RUN(resize_rekey);
	RUN(descriptors);
	RUN(reader_gone);
	RUN(closed_fds);
	RUN(fatal_signal);

	return test_result();
}
