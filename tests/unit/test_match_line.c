// SPDX-License-Identifier: GPL-3.0-or-later
/* The criteria of Match lines. */

#define _GNU_SOURCE	/* unshare */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/config.h"
#include "util/mem.h"

#define PATH_SIZE	(TEST_DIR_MAX + 64)
#define TEXT_SIZE	(2 * PATH_SIZE)
/* The tool that sets up interfaces, wherever it is. */
#define IP		"PATH=/usr/sbin:/sbin:/usr/bin:/bin ip "
/* A child's exit status where it cannot make a namespace. */
#define NO_NAMESPACE	77

static char dir[TEST_DIR_MAX];

/* Take @text for "Alias", as "me", to run @command, or a shell if NULL. */
static int take(struct config *c, const char *text, const char *command)
{
	config_init(c);
	c->command = command;
	CHECK_EQ(config_target(c, "Alias", NULL, dir, "me"), 0);

	return config_parse(c, text, strlen(text), "cfg");
}

/* Whether the @criteria hold after the lines @before. */
static bool holds(const char *before, const char *criteria,
		  const char *command)
{
	char text[TEXT_SIZE];
	struct config c;
	bool yes;
	int err;

	snprintf(text, sizeof(text), "%s\nMatch %s\nConnectTimeout 9\n",
		 before, criteria);
	err = take(&c, text, command);
	if (err)
		fprintf(stderr, "%s: %s\n", criteria, c.err);

	CHECK_EQ(err, 0);
	yes = c.connect_timeout == 9;
	config_free(&c);

	return yes;
}

#define HOLDS(criteria)		CHECK(holds("", criteria, NULL))
#define HOLDS_NOT(criteria)	CHECK(!holds("", criteria, NULL))

TEST(names)
{
	HOLDS("host alias");
	HOLDS("host=x,al?as");
	HOLDS("HOST ALIAS HoSt=A*");
	HOLDS_NOT("host *,!alias");
	HOLDS("!host x");
	HOLDS_NOT("!host alias");
	HOLDS("user me localuser m?");
	HOLDS_NOT("user me localuser you");
	HOLDS_NOT("localuser you user me");
	HOLDS_NOT("user ME");
	HOLDS("version macSSH_*");
	HOLDS_NOT("version OpenSSH_*");
	HOLDS("all");
	HOLDS_NOT("!all");
	HOLDS("user me all");
	HOLDS_NOT("user you all");
	HOLDS("host alias # user you");

	/* What was set before counts, not what is only given. */
	CHECK(holds("HostName real.%h\nUser you", "host real.alias user you "
		    "originalhost alias localuser me", NULL));
	CHECK(!holds("HostName real", "host alias", NULL));
	CHECK(!holds("HostName real", "originalhost real", NULL));
	CHECK(holds("Host x\nUser you\nHost *", "user me", NULL));
}

TEST(command)
{
	CHECK(holds("", "command \"ls *\" sessiontype exec", "ls -l"));
	CHECK(!holds("", "command ls", "ls -l"));
	CHECK(!holds("", "command ''", "ls -l"));
	CHECK(!holds("", "sessiontype shell", "ls -l"));
	HOLDS("command '' sessiontype=shell");
	HOLDS("command=");
	CHECK(holds("", "command '' sessiontype shell", ""));
	HOLDS("!command *");
	HOLDS_NOT("sessiontype none,subsystem,exec");

	/* As OpenSSH: not RemoteCommand's. */
	CHECK(holds("RemoteCommand ls", "command '' sessiontype shell",
		    NULL));
}

TEST(tags)
{
	struct config c;

	HOLDS("tagged ''");
	HOLDS("tagged=");
	HOLDS_NOT("tagged *");
	CHECK(holds("Tag work", "tagged home,w*", NULL));
	CHECK(!holds("Tag work", "tagged WORK", NULL));
	CHECK(!holds("Tag work", "tagged ''", NULL));

	/* -P's is first, and any text. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", NULL, dir, "me"), 0);
	CHECK_EQ(config_tag(&c, "a b"), 0);
	CHECK_EQ(config_tag(&c, "c"), 0);
	CHECK_EQ(config_parse(&c, "Tag d\nMatch tagged 'a b'\nPort 5",
			      strlen("Tag d\nMatch tagged 'a b'\nPort 5"),
			      "cfg"), 0);
	CHECK_EQ(c.port, 5);
	config_free(&c);
}

/* Whether an interface that is up has the address @text. */
static bool has_address(const char *text)
{
	char addr[INET6_ADDRSTRLEN];
	struct ifaddrs *all;
	bool found = false;

	if (getifaddrs(&all))
		return false;

	for (struct ifaddrs *i = all; i; i = i->ifa_next) {
		const struct sockaddr *sa = i->ifa_addr;
		const void *p;

		if (!sa || !(i->ifa_flags & IFF_UP))
			continue;

		if (sa->sa_family == AF_INET)
			p = &((const struct sockaddr_in *)sa)->sin_addr;
		else if (sa->sa_family == AF_INET6)
			p = &((const struct sockaddr_in6 *)sa)->sin6_addr;
		else
			continue;

		found |= inet_ntop(sa->sa_family, p, addr, sizeof(addr)) &&
			 !strcmp(addr, text);
	}

	freeifaddrs(all);

	return found;
}

TEST(networks)
{
	/* TEST-NET-1 and the documentation prefix are no one's. */
	HOLDS_NOT("localnetwork 192.0.2.0/24,2001:db8::/32,192.0.2.1");
	HOLDS("!localnetwork 192.0.2.0/24");

	if (has_address("127.0.0.1")) {
		HOLDS("localnetwork 127.0.0.1");
		HOLDS("localnetwork 127.0.0.0/8");
		HOLDS("localnetwork 127.0/16");
		HOLDS("localnetwork 127.0.0.0/31");
		HOLDS("localnetwork 0.0.0.0/0");
		HOLDS("localnetwork 192.0.2.0/24,127.0.0.1/32");
		HOLDS("localnetwork 127.0.0.1/32,192.0.2.0/24");
		HOLDS("localnetwork 127.0.0.0/8,127.0.0.1");
		HOLDS_NOT("localnetwork 127.0.0.2/31");
		HOLDS_NOT("localnetwork 127.0.0.0");
		HOLDS_NOT("localnetwork 126.0.0.0/8");
		HOLDS_NOT("localnetwork ::127.0.0.1");
	}

	if (has_address("::1")) {
		HOLDS("localnetwork ::1");
		HOLDS("localnetwork ::/127");
		HOLDS("localnetwork ::/0");
		HOLDS_NOT("localnetwork ::/128");
		HOLDS_NOT("localnetwork ::2/127");

		/* Its first byte is 0, but it is no IPv4 address. */
		HOLDS_NOT("localnetwork 0.0.0.0/8");
	}
}

/* Root of a network of our own, with only a lo, which is down. */
static bool enter_namespace(void)
{
	unsigned int uid = getuid();
	char map[64];
	bool ok;
	int fd;

	if (unshare(CLONE_NEWUSER | CLONE_NEWNET))
		return false;

	snprintf(map, sizeof(map), "0 %u 1", uid);
	fd = open("/proc/self/uid_map", O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return false;

	ok = write(fd, map, strlen(map)) > 0;
	close(fd);

	return ok && !system(IP "addr add 192.0.2.1/24 dev lo 2>/dev/null");
}

/* Only an interface that is up counts, and no address of its link. */
static void interfaces(void)
{
	HOLDS_NOT("localnetwork 192.0.2.0/24");
	CHECK_EQ(system(IP "link set lo up"), 0);
	HOLDS("localnetwork 192.0.2.0/24");

	if (system(IP "addr add fe80::1/64 dev lo 2>/dev/null"))
		return;

	HOLDS_NOT("localnetwork fe80::/10");
	HOLDS("localnetwork ::/0");
}

TEST(interfaces)
{
	int status;
	pid_t pid;

	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		if (!enter_namespace())
			_exit(NO_NAMESPACE);

		interfaces();
		_exit(test_result());
	}

	CHECK_EQ(waitpid(pid, &status, 0), pid);

	if (WIFEXITED(status) && WEXITSTATUS(status) == NO_NAMESPACE)
		fprintf(stderr, "no network namespace or ip here: interfaces "
			"are not tested\n");
	else
		CHECK_EQ(status, 0);
}

TEST(exec)
{
	char text[TEXT_SIZE], path[PATH_SIZE];
	struct config c;

	HOLDS("exec true");
	HOLDS("!exec 'exit 7'");
	HOLDS_NOT("exec 'exit 7'");
	HOLDS_NOT("exec 'read line'");
	HOLDS("exec \"echo hidden; test %n%h%p%r%% = AliasAlias22me%%\"");
	CHECK(holds("Port 7\nUser you\nHostName real",
		    "exec 'test %n%h%p%r = Aliasreal7you'", NULL));

	/* Run only where all before it held. */
	snprintf(path, sizeof(path), "%s/ran", dir);
	snprintf(text, sizeof(text), "host x exec 'touch %s'", path);
	HOLDS_NOT(text);
	CHECK(access(path, F_OK));
	snprintf(text, sizeof(text), "host alias exec 'touch %s' user you",
		 path);
	HOLDS_NOT(text);
	CHECK(!access(path, F_OK));

	/* By $SHELL, which is there, or not. */
	CHECK_EQ(setenv("SHELL", "/bin/false", 1), 0);
	HOLDS_NOT("exec true");
	CHECK_EQ(setenv("SHELL", "/nonexistent/sh", 1), 0);
	CHECK_EQ(take(&c, "Match exec true\n", NULL), -EINVAL);
	CHECK(strstr(c.err, "cfg:1: Match exec: cannot run /nonexistent/sh: "));
	config_free(&c);
	CHECK_EQ(setenv("SHELL", "", 1), 0);
	HOLDS("exec true");
	unsetenv("SHELL");
	HOLDS("exec true");

	/* A user's name from the command line is not for the shell. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", NULL, dir, "me"), 0);
	CHECK_EQ(config_option(&c, "User=$(id)"), 0);
	CHECK_EQ(config_parse(&c, "Match exec %r", strlen("Match exec %r"),
			      "cfg"), -EINVAL);
	CHECK(strstr(c.err, "$(id): not a user name"));
	config_free(&c);
}

TEST(errors)
{
	static const struct {
		const char *text, *err;
	} bad[] = {
		{ "Match\n", "cfg:1: Match needs a criterion" },
		{ "Match foo x\n", "cfg:1: Match: unknown criterion foo" },
		{ "Match hos x\n", "Match: unknown criterion hos" },
		{ "Match hosts=x\n", "Match: unknown criterion hosts=x" },
		{ "Match '' x\n", "Match: unknown criterion" },
		{ "Match ! x\n", "Match: unknown criterion" },
		{ "Match host\n", "Match host needs a value" },
		{ "Match host ''\n", "Match host needs a value" },
		{ "Match user=\n", "Match user needs a value" },
		{ "Match user a user b all\n", "Match all takes no other" },
		{ "Match all user a\n", "Match all takes no other" },
		{ "Match !final all\n", "Match final: not in macSSH yet" },
		{ "Match canonical\n", "Match canonical: not in macSSH yet" },
		{ "Match localnetwork 10.0.0.1/8\n", "10.0.0.1/8 is not a" },
		{ "Match localnetwork 10.0.0.0/33\n", "10.0.0.0/33 is not a" },
		{ "Match localnetwork ::/129\n", "::/129 is not a network" },
		{ "Match localnetwork ::/0128\n", "::/0128 is not a network" },
		{ "Match localnetwork 10.0.0.0/\n", "10.0.0.0/ is not a" },
		{ "Match localnetwork 10.0.0.0/8x\n", "10.0.0.0/8x is not" },
		{ "Match localnetwork 0.0.0.0/0,\n", ":  is not a network" },
		{ "Match localnetwork x\n", ": x is not a network" },
		{ "Match localnetwork 1.2.3.4.5\n", "1.2.3.4.5 is not a" },
		{ "Match localnetwork 0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:"
		  "0:0:0:0:0:0:0:0:0:0\n", "is not a network" },
		{ "Match exec 'kill $$'\n", "Match exec: kill $$ was ended" },
		{ "Match host x exec %x\n", "Match exec: unknown token %x" },
		{ "Host x\nMatch foo x\n", "cfg:2: Match: unknown criterion" },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		CHECK_EQ(take(&c, bad[i].text, NULL), -EINVAL);

		if (!strstr(c.err, bad[i].err))
			fprintf(stderr, "%s: %s\n", bad[i].text, c.err);

		CHECK(strstr(c.err, bad[i].err));
		config_free(&c);
	}

	/* Words around the length of the longest network. */
	for (size_t n = INET6_ADDRSTRLEN; n < 2 * INET6_ADDRSTRLEN; n++) {
		char text[TEXT_SIZE] = "Match localnetwork ";

		memset(text + strlen(text), 'x', n);
		CHECK_EQ(take(&c, text, NULL), -EINVAL);
		CHECK(strstr(c.err, "xxx is not a network"));
		config_free(&c);
	}

	config_init(&c);
	CHECK_EQ(config_option(&c, "Match all"), -EINVAL);
	CHECK(strstr(c.err, "Match is not an option"));
	config_free(&c);
}

/* Lines until the next Host or Match, also from another file. */
TEST(blocks)
{
	char path[PATH_SIZE], text[TEXT_SIZE];
	struct config c;
	FILE *f;

	CHECK_EQ(take(&c, "Match user you\nPort 1\nHost Alias\nPort 2\n"
			  "Match all\nPort 3\nUser u\n", NULL), 0);
	CHECK_EQ(c.port, 2);
	CHECK(c.user && !strcmp(c.user, "u"));
	config_free(&c);

	/* In a file that does not apply, no Match does, or runs a command. */
	snprintf(path, sizeof(path), "%s/more", dir);
	f = fopen(path, "w");
	CHECK(f);
	fprintf(f, "Match all\nPort 4\nMatch exec 'touch %s/more-ran'\n", dir);
	fclose(f);
	snprintf(text, sizeof(text), "Host x\nInclude %s\nMatch all\nPort 5\n",
		 path);
	CHECK_EQ(take(&c, text, NULL), 0);
	CHECK_EQ(c.port, 5);
	config_free(&c);
	snprintf(path, sizeof(path), "%s/more-ran", dir);
	CHECK(access(path, F_OK));
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_match_line");

	/* Whatever this machine's user has is not the test's. */
	CHECK_EQ(setenv("SHELL", "/bin/sh", 1), 0);

	RUN(names);
	RUN(command);
	RUN(tags);
	RUN(networks);
	RUN(interfaces);
	RUN(exec);
	RUN(errors);
	RUN(blocks);

	return test_result();
}
