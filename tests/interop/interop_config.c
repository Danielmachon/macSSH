// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * macssh -G against OpenSSH's ssh -G, for the same configuration file
 * and command line: every line macssh prints, ssh prints too, and in
 * the same order. Only the algorithm lists differ, since macSSH's are
 * fixed.
 *
 * usage: interop_config DIR, the directory tests/ext/openssh.sh built in.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../unit/test.h"
#include "util/mem.h"

#define OPENSSH		"openssh-10.7p1"
#define PATH_SIZE	4352
#define OUT_MAX		65536
#define ARGS_MAX	32
#define LINES_MAX	512
#define CFG_MODE	0600

static char macssh_path[PATH_SIZE], ssh_path[PATH_SIZE], cfg[PATH_SIZE];

/* What macSSH has no choice in, so prints its own way. */
static const char *const fixed[] = {
	"ciphers", "hostkeyalgorithms", "kexalgorithms",
	"pubkeyacceptedalgorithms",
};

/* Run @prog -G -F cfg @args with stdout at @out; its exit status. */
static int run_g(const char *prog, const char *const *args, char *out)
{
	char *argv[ARGS_MAX];
	FILE *f = tmpfile();
	int n = 0, status;
	size_t len;
	pid_t pid;

	CHECK(f);

	if (!f)
		return -1;

	argv[n++] = (char *)prog;
	argv[n++] = "-G";
	argv[n++] = "-F";
	argv[n++] = cfg;

	for (; *args && n + 1 < ARGS_MAX; args++)
		argv[n++] = (char *)*args;

	argv[n] = NULL;
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		int null = open("/dev/null", O_RDWR);

		dup2(null, STDIN_FILENO);
		dup2(fileno(f), STDOUT_FILENO);
		dup2(null, STDERR_FILENO);
		execv(prog, argv);
		_exit(EXIT_FAILURE);
	}

	status = -1;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		status = -1;
	else
		status = WEXITSTATUS(status);

	rewind(f);
	len = fread(out, 1, OUT_MAX - 1, f);
	out[len] = '\0';
	fclose(f);

	return status;
}

/* Split @text into its lines, in place. */
static size_t lines(char *text, char **line)
{
	size_t n = 0;

	for (char *s = strtok(text, "\n"); s && n < LINES_MAX;
	     s = strtok(NULL, "\n"))
		line[n++] = s;

	return n;
}

static bool same_keyword(const char *a, const char *b)
{
	size_t n = strcspn(a, " ");

	return n == strcspn(b, " ") && !strncmp(a, b, n);
}

static bool is_fixed(const char *line)
{
	for (size_t i = 0; i < ARRAY_SIZE(fixed); i++) {
		if (same_keyword(line, fixed[i]))
			return true;
	}

	return false;
}

/* A file that only ssh looks for by itself: of a key macSSH does not take. */
static bool is_other_key(const char *line)
{
	static const char *const files[] = {
		"identityfile ~/.ssh/id_rsa", "identityfile ~/.ssh/id_ecdsa",
		"identityfile ~/.ssh/id_ecdsa_sk",
		"identityfile ~/.ssh/id_ecdsa384_sk",
		"identityfile ~/.ssh/id_mldsa87_p384",
		"identityfile ~/.ssh/id_ed25519",
		"identityfile ~/.ssh/id_ed25519_sk",
	};

	for (size_t i = 0; i < ARRAY_SIZE(files); i++) {
		if (!strcmp(line, files[i]))
			return true;
	}

	return false;
}

/* That @mine has the line @ssh, if it has the keyword at all. */
static void check_there(const char *ssh, char *const *mine, size_t n)
{
	bool keyword = false;

	for (size_t i = 0; i < n; i++) {
		if (!strcmp(mine[i], ssh))
			return;

		keyword |= same_keyword(mine[i], ssh);
	}

	if (!keyword || is_fixed(ssh) || is_other_key(ssh))
		return;

	fprintf(stderr, "ssh -G says \"%s\", macssh -G not\n", ssh);
	test_failures++;
}

/* Write @text as the file @path. */
static void put(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	CHECK(f);

	if (!f)
		exit(EXIT_FAILURE);

	fputs(text, f);
	fclose(f);
	CHECK_EQ(chmod(path, CFG_MODE), 0);
}

/*
 * Every line of macssh -G is a line of ssh -G, after the one before it,
 * and none is missing, as of the keywords that have several; @want is a
 * line macssh must print.
 */
static void compare(const char *text, const char *const *args,
		    const char *want)
{
	static char ours[OUT_MAX], theirs[OUT_MAX];
	char *mine[LINES_MAX], *ssh[LINES_MAX];
	size_t n_mine, n_ssh, at = 0;
	bool seen = false;

	put(cfg, text);
	CHECK_EQ(run_g(macssh_path, args, ours), 0);
	CHECK_EQ(run_g(ssh_path, args, theirs), 0);
	n_mine = lines(ours, mine);
	n_ssh = lines(theirs, ssh);
	CHECK(n_mine > 0 && n_ssh > 0);

	for (size_t i = 0; i < n_mine; i++) {
		size_t j = at;

		seen |= !strcmp(mine[i], want);

		if (is_fixed(mine[i]))
			continue;

		while (j < n_ssh && strcmp(mine[i], ssh[j]))
			j++;

		if (j == n_ssh) {
			fprintf(stderr, "%s: macssh -G says \"%s\", ssh -G "
				"not, or not here\n", want, mine[i]);
			test_failures++;
			continue;
		}

		at = j + 1;
	}

	for (size_t i = 0; i < n_ssh; i++)
		check_there(ssh[i], mine, n_mine);

	if (!seen)
		fprintf(stderr, "macssh -G does not say \"%s\"\n", want);

	CHECK(seen);
}

/* What both take; ssh's defaults for these differ from ours. */
#define COMMON \
	"Host *\n" \
	"  UserKnownHostsFile /kh/user /kh/user2\n" \
	"  GlobalKnownHostsFile /kh/global\n" \
	"  IdentityAgent /agent.sock\n" \
	"  IdentityFile /keys/default\n"

TEST(host_block)
{
	static const char text[] =
		"IgnoreUnknown UseKeychain,Gssapi*\n"
		"UseKeychain yes\n"
		"Host a\n"
		"  HostName %h.example.org\n"
		"  Port 2222\n"
		"  User someone\n"
		"  HashKnownHosts yes\n"
		"  StrictHostKeyChecking accept-new\n"
		"  LogLevel DEBUG1\n"
		"  RequestTTY force\n"
		"  ServerAliveInterval 30\n"
		"  ServerAliveCountMax 5\n"
		"  ConnectTimeout 10\n"
		"  UpdateHostKeys no\n"
		"  SendEnv LANG LC_*\n"
		"  SendEnv GIT_PROTOCOL\n"
		"  IdentityFile /keys/one\n"
		"  IdentityFile /keys/two\n"
		"  ProxyCommand nc relay 22\n"
		"  RemoteCommand cd /srv/%h && exec \"$SHELL\" # %r %p %n %%\n"
		COMMON;

	compare(text, (const char *const[]){ "a", NULL },
		"hostname a.example.org");
	compare(text, (const char *const[]){ "a", NULL },
		"ignoreunknown UseKeychain,Gssapi*");
	compare(text, (const char *const[]){ "a", NULL },
		"remotecommand cd /srv/a.example.org && exec \"$SHELL\" "
		"# someone 2222 a %");
	compare(text, (const char *const[]){ "b", NULL }, "host b");
	compare(text, (const char *const[]){ "x@a", NULL }, "user x");

	/* One spelling: names in lower case, addresses in their usual form. */
	compare(text, (const char *const[]){ "Example.COM", NULL },
		"hostname example.com");
	compare(text, (const char *const[]){ "FE80::1%ETH0", NULL },
		"hostname FE80::1%ETH0");
	compare(text, (const char *const[]){ "FE80::0001", NULL },
		"hostname fe80::1");
	compare(text, (const char *const[]){ "2001:DB8::A", NULL },
		"hostname 2001:DB8::A");
	compare(text, (const char *const[]){ "0X7F.1", NULL },
		"hostname 127.0.0.1");
	compare(text, (const char *const[]){ "::FFFF:1.2.3.4", NULL },
		"hostname ::FFFF:1.2.3.4");
}

/* What ssh -G prints as it is written, what expanded, and what not. */
TEST(as_written)
{
	static const char *const commands[] = {
		"none # x", "\"none\"", "'none'", "none x",
	};
	const char *const h[] = { "h", NULL };
	static const char text[] =
		"GlobalKnownHostsFile ~/global\n"
		"UserKnownHostsFile ~/user\n"
		"IdentityAgent ~/agent\n"
		"IdentityFile ~/.ssh/k\n"
		"ProxyCommand nc %h %p 100%%\n"
		"RemoteCommand echo %h 100%%\n";
	char cmd[128], want[128];

	compare(text, h, "proxycommand nc %h %p 100%%");
	compare(text, h, "identityfile ~/.ssh/k");
	compare(text, h, "globalknownhostsfile ~/global");
	compare(text, h, "remotecommand echo h 100%");

	/* No agent's line by default; the other files are as ssh's. */
	compare("GlobalKnownHostsFile /kh/global\n", h,
		"identityfile ~/.ssh/id_mldsa44_ed25519");

	/* Only none as it is turns a command off. */
	for (size_t i = 0; i < ARRAY_SIZE(commands); i++) {
		snprintf(cmd, sizeof(cmd), "GlobalKnownHostsFile /kh/global\n"
			 "ProxyCommand %s\n", commands[i]);
		snprintf(want, sizeof(want), "proxycommand %s", commands[i]);
		compare(cmd, h, want);
		snprintf(cmd, sizeof(cmd), "GlobalKnownHostsFile /kh/global\n"
			 "RemoteCommand=%s\n", commands[i]);
		snprintf(want, sizeof(want), "remotecommand %s", commands[i]);
		compare(cmd, h, want);
	}
}

/* Each token as ssh has it, in the values that -G expands. */
TEST(tokens)
{
	static const char text[] =
		"Host a\n"
		"  HostName %h.Example.org\n"
		"  User %u-%k-%n\n"
		"  Port 2222\n"
		"  RemoteCommand %C %d %h %i %j %k %L %l %n %p %r %u %% "
		"${HOME}\n"
		"  UserKnownHostsFile /kh/%C /%l/%u ~/%h/%p ${HOME}/${PATH}\n"
		"  IdentityAgent ~/%r/${HOME}/%n.sock\n"
		"  IdentityFile ~/%r/${HOME}\n"
		COMMON;

	compare(text, (const char *const[]){ "a", NULL },
		"hostname a.example.org");
	compare(text, (const char *const[]){ "b@a", NULL }, "user b");
	compare(text, (const char *const[]){ "-p23", "a", NULL }, "port 23");
	compare("IdentityAgent $NOT_SET\n" COMMON,
		(const char *const[]){ "a", NULL }, "identityagent $NOT_SET");
}

/* Include, by names that do not depend on where OpenSSH has its files. */
TEST(include)
{
	char text[5 * PATH_MAX], d[PATH_MAX + 8], *slash;
	char name[sizeof(d) + 32];
	static const struct {
		const char *name, *text;
	} files[] = {
		{ "1", "Port 11\nHost b\nUser bee\n" },
		{ "2", "Port 12\nHost a\nUser ay\n" },
		{ "a-23-x", "ConnectTimeout 5\n" },
		{ "c.example.org-22-x", "ConnectTimeout 6\n" },
	};

	CHECK(realpath(cfg, d));
	slash = strrchr(d, '/');
	strcpy(slash, "/inc");
	CHECK(!mkdir(d, 0700) || errno == EEXIST);

	for (size_t i = 0; i < ARRAY_SIZE(files); i++) {
		snprintf(name, sizeof(name), "%s/%s", d, files[i].name);
		put(name, files[i].text);
	}

	snprintf(text, sizeof(text),
		 "Host c\n  HostName %%h.example.org\n  Port 22\n"
		 "Host x\n  Port 99\n  Include %s/2\n"
		 "Host *\n  Include %s/none/* %s/%%k-%%p-x %s/[0-9]\n"
		 "  User last\n" COMMON, d, d, d, d);
	compare(text, (const char *const[]){ "a", NULL }, "port 11");
	compare(text, (const char *const[]){ "a", NULL }, "user ay");
	compare(text, (const char *const[]){ "b", NULL }, "user bee");
	compare(text, (const char *const[]){ "x", NULL }, "port 99");
	compare(text, (const char *const[]){ "x", NULL }, "user last");
	compare(text, (const char *const[]){ "-p23", "a", NULL },
		"connecttimeout 5");
	compare(text, (const char *const[]){ "-p23", "c", NULL },
		"connecttimeout none");
	compare(text, (const char *const[]){ "c", NULL }, "connecttimeout 6");
}

/* A SendEnv line for each Match that holds; all are printed. */
TEST(match)
{
	static const char text[] =
		"Match host a\n  SendEnv M1\n"
		"Match host b,a* user=me\n  SendEnv M2\n"
		"Match !host a\n  SendEnv M3\n"
		"Match host *,!a\n  SendEnv M4\n"
		"Match originalhost A localuser *\n  SendEnv M5\n"
		"Match user me host x\n  SendEnv M6\n"
		"Match all\n  SendEnv M7\n"
		"Match !all\n  SendEnv M8\n"
		"Match user me all\n  SendEnv M9\n"
		"Match localnetwork 127.0.0.0/8,192.0.2.0/24\n  SendEnv M10\n"
		"Match localnetwork 127.0/16\n  SendEnv M11\n"
		"Match localnetwork 192.0.2.0/24\n  SendEnv M12\n"
		"Match !localnetwork 192.0.2.1\n  SendEnv M13\n"
		"Match localnetwork fe80::/10\n  SendEnv M14\n"
		"Match exec \"test %h%k%n%p%r = aaa22me\"\n  SendEnv M15\n"
		"Match exec false\n  SendEnv M16\n"
		"Match !exec 'exit 3'\n  SendEnv M17\n"
		"Match command \"ls *\"\n  SendEnv M18\n"
		"Match command ''\n  SendEnv M19\n"
		"Match sessiontype exec\n  SendEnv M20\n"
		"Match sessiontype shell,none\n  SendEnv M21\n"
		"Host a\n  HostName real.%h\n  User you\n"
		"Match host real.a\n  SendEnv M22\n"
		"Match host a\n  SendEnv M23\n"
		"Match originalhost a user you\n  SendEnv M24\n"
		"Match exec \"test %h%k%n = real.areal.aa\"\n  SendEnv M25\n"
		"Match tagged ''\n  SendEnv M26\n"
		"Match tagged t*\n  SendEnv M27\n"
		"Match user me tagged ''\n  Tag late\n"
		"Match tagged late\n  SendEnv M28\n"
		"Match all\n"
		COMMON;

	compare(text, (const char *const[]){ "a", NULL }, "sendenv M24");
	compare(text, (const char *const[]){ "-Ptag", "me@a", NULL },
		"tag tag");
	compare(text, (const char *const[]){ "-P", "", "a", NULL }, "tag ");
	compare(text, (const char *const[]){ "-oTag=late", "-Pt", "a", NULL },
		"sendenv M28");
	compare(text, (const char *const[]){ "me@a", NULL }, "sendenv M15");
	compare(text, (const char *const[]){ "me@a", "ls", "-l", NULL },
		"sendenv M18");
	compare(text, (const char *const[]){ "A", NULL }, "sendenv M5");
}

TEST(command_line)
{
	static const char text[] =
		"Host a\n"
		"  Port 2222\n"
		"  RequestTTY yes\n"
		"  StrictHostKeyChecking ask\n"
		COMMON;

	compare(text, (const char *const[]){
		"-p", "2200", "-o", "StrictHostKeyChecking yes",
		"-o", "ConnectTimeout=none", "-l", "cmd", "a", NULL },
		"port 2200");
	compare(text, (const char *const[]){ "-o", "ConnectTimeout=0", "a",
		NULL }, "connecttimeout 0");
	compare(text, (const char *const[]){ "-o", "ConnectTimeout none",
		"-o", "ConnectTimeout 7", "a", NULL }, "connecttimeout 7");
	compare(text, (const char *const[]){ "-T", "a", NULL },
		"requesttty false");
	compare(text, (const char *const[]){ "-t", "b", NULL },
		"requesttty true");
	compare(text, (const char *const[]){ "-tt", "b", NULL },
		"requesttty force");
	compare(text, (const char *const[]){ "-v", "b", NULL },
		"loglevel DEBUG");
	compare(text, (const char *const[]){ "-vv", "b", NULL },
		"loglevel DEBUG2");
	compare(text, (const char *const[]){ "-vvvv", "b", NULL },
		"loglevel DEBUG3");
	compare(text, (const char *const[]){ "-q", "-v", "b", NULL },
		"loglevel DEBUG");
	compare(text, (const char *const[]){ "-q", "b", NULL },
		"loglevel QUIET");
	compare(text, (const char *const[]){ "b", NULL },
		"stricthostkeychecking ask");

	/* What OpenSSH's scp and sftp pass. */
	compare(text, (const char *const[]){
		"-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes",
		"-oRequestTTY=no", "-oControlMaster=no", "-oForwardAgent=no",
		"b", NULL }, "clearallforwardings yes");
	compare(text, (const char *const[]){
		"-oForwardX11 no", "-oPermitLocalCommand no",
		"-oClearAllForwardings yes", "-oControlMaster no",
		"-oForwardAgent no", "-oCompression no", "-obatchmode yes", "b",
		NULL },
		"forwardx11 no");
}

TEST(values)
{
	compare("UserKnownHostsFile none\n"
		"GlobalKnownHostsFile none\n"
		"IdentityAgent none\n"
		"IdentityFile /keys/k\n"
		"StrictHostKeyChecking yes\n"
		"UpdateHostKeys yes\n"
		"LogLevel FATAL\n",
		(const char *const[]){ "h", NULL }, "userknownhostsfile none");
	compare("UserKnownHostsFile /kh/one\n"
		"GlobalKnownHostsFile /kh/g1 /kh/g2\n"
		"IdentityAgent SSH_AUTH_SOCK\n"
		"IdentityFile /keys/k\n"
		"HashKnownHosts no\n"
		"RequestTTY auto\n"
		"LogLevel VERBOSE\n",
		(const char *const[]){ "h", NULL }, "loglevel VERBOSE");
	compare("UserKnownHostsFile /kh/one\n"
		"GlobalKnownHostsFile none\n"
		"IdentityAgent /a\n"
		"IdentityFile /keys/k\n"
		"LogLevel error\n",
		(const char *const[]){ "h", NULL }, "loglevel ERROR");
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	if (argc != 2) {
		fputs("usage: interop_config DIR\n", stderr);
		return EXIT_FAILURE;
	}

	if (slash)
		snprintf(macssh_path, sizeof(macssh_path), "%.*s../macssh",
			 (int)(slash - argv[0] + 1), argv[0]);
	else
		strcpy(macssh_path, "../macssh");

	snprintf(ssh_path, sizeof(ssh_path), "%s/" OPENSSH "/ssh", argv[1]);
	snprintf(cfg, sizeof(cfg), "%s/run", argv[1]);
	mkdir(cfg, 0700);
	snprintf(cfg, sizeof(cfg), "%s/run/config.cfg", argv[1]);
	RUN(host_block);
	RUN(as_written);
	RUN(tokens);
	RUN(include);
	RUN(match);
	RUN(command_line);
	RUN(values);

	return test_result();
}
