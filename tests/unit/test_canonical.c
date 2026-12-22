// SPDX-License-Identifier: GPL-3.0-or-later
/* A host's name in the DNS, and the second reading of the configuration. */

#define _GNU_SOURCE	/* RTLD_NEXT */

#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/canonical.h"
#include "client/config.h"
#include "client/conn.h"
#include "util/log.h"
#include "util/mem.h"

#define LOOKUPS_SIZE	512

/* The names there are, and what they are an alias of, if of any. */
static const struct {
	const char *name, *real;
} names[] = {
	{ "web.example.org.", NULL },
	{ "web.example.com.", NULL },
	{ "a.b.example.org.", NULL },
	{ "full.example.net.", NULL },
	{ "www.example.org.", "Host7.CDN.example.net." },
	{ "odd.example.org.", "$(id).example.net" },
	{ "bare", "bare.example.org" },
	{ "web", "web.example.org" },
};

/* What was looked up, with a blank after each. */
static char lookups[LOOKUPS_SIZE];
/* Another answer for any name but these, if not 0; and for these too. */
static int failure;
static bool all_fail;
static char dir[TEST_DIR_MAX];

/* Instead of the C library's; addresses are its own matter. */
int getaddrinfo(const char *name, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	struct addrinfo numeric = { .ai_flags = AI_NUMERICHOST };
	typeof(getaddrinfo) *next;
	int err;

	next = (typeof(next))dlsym(RTLD_NEXT, "getaddrinfo");

	if (hints->ai_flags & AI_NUMERICHOST)
		return next(name, service, hints, res);

	strcat(lookups, name);
	strcat(lookups, " ");

	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		if (all_fail || strcmp(names[i].name, name))
			continue;

		err = next("192.0.2.1", NULL, &numeric, res);
		if (!err && hints->ai_flags & AI_CANONNAME)
			(*res)->ai_canonname = strdup(names[i].real ?
						      names[i].real : name);

		return err;
	}

	return failure ? failure : EAI_NONAME;
}

#define BASE	"CanonicalizeHostname yes\n" \
		"CanonicalDomains example.org Example.COM\n"

/* Read @text twice if need be, as macssh does: the host in the end. */
static int take(struct config *c, const char *host, const char *text)
{
	bool again = false;
	int err;

	lookups[0] = '\0';
	config_init(c);
	CHECK_EQ(config_target(c, host, NULL, "/home/u", "u"), 0);
	err = config_parse(c, text, strlen(text), "cfg");
	if (!err)
		err = config_again(c, &again);

	if (!err && again)
		err = config_parse(c, text, strlen(text), "cfg");

	return err ? err : config_finish(c);
}

/* That @host becomes @want by @text, after these @asked. */
static void is(const char *host, const char *text, const char *want,
	       const char *asked)
{
	struct config c;
	int err;

	err = take(&c, host, text);
	if (err || strcmp(c.host_name, want) || strcmp(lookups, asked))
		fprintf(stderr, "%s by %s: %s, %s, after \"%s\"\n", host, text,
			c.host_name ? c.host_name : "none", c.err, lookups);

	CHECK_EQ(err, 0);
	CHECK(c.host_name && !strcmp(c.host_name, want));
	CHECK(!strcmp(lookups, asked));
	config_free(&c);
}

TEST(domains)
{
	is("web", BASE, "web.example.org", "web.example.org. ");
	is("WEB", BASE, "web.example.org", "web.example.org. ");
	is("web", "CanonicalizeHostname yes\nCanonicalDomains b.c example.com",
	   "web.example.com", "web.b.c. web.example.com. ");
	is("none", BASE, "none", "none.example.org. none.example.com. ");
	is("full.example.net.", BASE, "full.example.net",
	   "full.example.net. ");
	is("nohost.", BASE, "nohost.", "nohost. ");

	/* Not asked for, an address, or a proxy's to look up. */
	is("web", "CanonicalDomains example.org\n", "web", "");
	is("web", "CanonicalizeHostname no\n" BASE, "web", "");
	is("web", "CanonicalDomains example.org\nMatch final\n", "web", "");
	is("10.0.0.1", BASE, "10.0.0.1", "");
	is("::0:1", BASE, "::1", "");
	is("999.1", "CanonicalizeMaxDots 9\n" BASE, "999.1", "");
	is("web", BASE "ProxyCommand nc %h\n", "web", "");
	is("web", BASE "ProxyCommand none\n", "web.example.org",
	   "web.example.org. ");
	is("web", "CanonicalizeHostname always\nProxyCommand nc %h\n" BASE,
	   "web.example.org", "web.example.org. ");
	is("web", "CanonicalizeHostname yes\nCanonicalDomains None\n", "web",
	   "");

	/* By its dots: one at most, unless CanonicalizeMaxDots says so. */
	is("a.b", BASE, "a.b.example.org", "a.b.example.org. ");
	is("a.b.c", BASE, "a.b.c", "");
	is("a.b", BASE "CanonicalizeMaxDots 0\n", "a.b", "");

	/* HostName is what is looked for. */
	is("x", BASE "HostName %h.b\nHostName other\n", "x.b",
	   "x.b.example.org. x.b.example.com. ");
	is("x", BASE "HostName WEB\n", "web.example.org", "web.example.org. ");
}

TEST(aliases)
{
	is("www", BASE "CanonicalizePermittedCNAMEs *:*\n",
	   "host7.cdn.example.net", "www.example.org. ");
	is("www", BASE "CanonicalizePermittedCNAMEs *\n",
	   "host7.cdn.example.net", "www.example.org. ");
	is("www", BASE "CanonicalizePermittedCNAMEs "
	   "x:* WWW.*,*.org:*.CDN.example.net\n", "host7.cdn.example.net",
	   "www.example.org. ");
	is("www", BASE "CanonicalizePermittedCNAMEs *:*.example.org\n",
	   "www.example.org", "www.example.org. ");
	is("www", BASE "CanonicalizePermittedCNAMEs *.com:*\n",
	   "www.example.org", "www.example.org. ");
	is("www", BASE "CanonicalizePermittedCNAMEs none\n"
	   "CanonicalizePermittedCNAMEs *:*\n", "www.example.org",
	   "www.example.org. ");
	is("www", BASE, "www.example.org", "www.example.org. ");

	/* But not from, or not to, these. */
	is("www", BASE "CanonicalizePermittedCNAMEs *.org,!www.*:*\n",
	   "www.example.org", "www.example.org. ");
	is("www", BASE "CanonicalizePermittedCNAMEs *:*,!host7.*\n",
	   "www.example.org", "www.example.org. ");

	/* Without a rule, nothing is asked only for its alias. */
	is("a.b.c", BASE "CanonicalizePermittedCNAMEs none\n", "a.b.c", "");
	is("a.b.c", BASE "CanonicalizePermittedCNAMEs *:*\n", "a.b.c",
	   "a.b.c ");

	/* One that is no name for a host. */
	is("odd", BASE "CanonicalizePermittedCNAMEs *:*\n", "odd.example.org",
	   "odd.example.org. ");

	/* In no domain: by the system's own rules. */
	is("bare", BASE "CanonicalizePermittedCNAMEs bare:*.example.org\n",
	   "bare.example.org",
	   "bare.example.org. bare.example.com. bare ");
}

/* That the connection to @host looks up @want, after these @asked. */
static void connects(const char *host, const char *text, const char *asked,
		     const char *want)
{
	const struct conn_opts opts = { 0 };
	struct conn conn;
	struct config c;
	size_t n;

	CHECK_EQ(take(&c, host, text), 0);
	n = strlen(lookups);
	CHECK(!strcmp(lookups, asked));
	all_fail = true;
	CHECK(conn_open(&conn, &c, &opts));
	all_fail = false;

	if (strcmp(lookups + n, want))
		fprintf(stderr, "%s: connected to \"%s\"\n", host, lookups + n);

	CHECK(!strcmp(lookups + n, want));
	conn_close(&conn);
	config_free(&c);
}

/* By the name that was found, so that it is the same host. */
TEST(connection)
{
	connects("web", BASE, "web.example.org. ", "web.example.org. ");
	connects("full.example.net.", BASE, "full.example.net. ",
		 "full.example.net. ");
	connects("www", BASE "CanonicalizePermittedCNAMEs *:*\n",
		 "www.example.org. ", "www.example.org. ");
	connects("bare", BASE "CanonicalizePermittedCNAMEs *:*\n",
		 "bare.example.org. bare.example.com. bare ", "bare ");
	connects("none", BASE "CanonicalizePermittedCNAMEs *:*\n",
		 "none.example.org. none.example.com. none ", "none ");
	connects("web", "", "", "web ");
}

TEST(not_found)
{
	int saved = dup(STDERR_FILENO);
	FILE *tmp = tmpfile();
	char said[512] = "";
	struct config c;

	CHECK_EQ(take(&c, "nohost", BASE "CanonicalizeFallbackLocal no\n"),
		 -EINVAL);
	CHECK(strstr(c.err, "nohost is in none of CanonicalDomains"));
	config_free(&c);

	/* An answer that did not come is not a no; the next may come. */
	CHECK(tmp && saved >= 0);
	fflush(stderr);
	dup2(fileno(tmp), STDERR_FILENO);
	failure = EAI_AGAIN;
	is("web", "CanonicalizeHostname yes\nCanonicalDomains b.c "
	   "example.com\n", "web.example.com", "web.b.c. web.example.com. ");
	failure = 0;
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(tmp);
	CHECK(fgets(said, sizeof(said), tmp));
	CHECK(strstr(said, "cannot look up web.b.c.: "));
	fclose(tmp);
}

/* The second time, Host and Match see the host's name. */
TEST(second)
{
	char path[TEST_DIR_MAX + 16], text[TEST_DIR_MAX + 64];
	struct config c;
	FILE *f;

	CHECK_EQ(take(&c, "web", BASE
		      "Host web\nPort 1\nIdentityFile /k\nSendEnv A\n"
		      "Host *.example.org\nConnectTimeout 2\n"
		      "Match originalhost web host web.example.org canonical\n"
		      "ServerAliveInterval 3\n"
		      "Match !canonical\nServerAliveCountMax 4\n"
		      "Match final host *.org exec 'test %h%n = "
		      "web.example.orgweb'\nUser v\n"), 0);
	CHECK_EQ(c.port, 1);
	CHECK_EQ(c.connect_timeout, 2);
	CHECK_EQ(c.alive_interval, 3);
	CHECK_EQ(c.alive_count_max, 4);
	CHECK(!strcmp(c.user, "v"));
	CHECK_EQ(c.identities.n, 1);
	CHECK_EQ(c.send_env.n, 1);
	config_free(&c);

	/* Match final asks for it alone, then by HostName. */
	CHECK_EQ(take(&c, "web", "HostName Real\nMatch final\nPort 1\n"
				 "Match host real\nHostName %h.no\n"
				 "Host real\nConnectTimeout 2\n"), 0);
	CHECK_EQ(c.port, 1);
	CHECK_EQ(c.connect_timeout, 2);
	CHECK(!strcmp(c.host_name, "real"));
	CHECK(!lookups[0]);
	config_free(&c);

	/* CanonicalizeHostname, too; and so does a Match final anywhere. */
	CHECK_EQ(take(&c, "web", BASE "Match canonical\nPort 1\n"), 0);
	CHECK_EQ(c.port, 1);
	config_free(&c);
	CHECK_EQ(take(&c, "web", "Match host nope final\n"), 0);
	CHECK(c.second);
	config_free(&c);
	snprintf(path, sizeof(path), "%s/final", dir);
	f = fopen(path, "w");
	CHECK(f && fputs("Match final\nPort 1\n", f) >= 0);

	if (f)
		fclose(f);

	snprintf(text, sizeof(text), "Host nope\nInclude %s\n", path);
	CHECK_EQ(chmod(path, 0600), 0);
	CHECK_EQ(take(&c, "web", text), 0);
	CHECK(c.second && c.port != 1);
	config_free(&c);

	/* These do not. */
	CHECK_EQ(take(&c, "web", "Match canonical\nPort 1\nMatch !final\n"
				 "Port 2\n"), 0);
	CHECK_EQ(c.port, 2);
	CHECK(!c.second);
	config_free(&c);
	CHECK_EQ(take(&c, "web", "HostName real\nHost real\nPort 1\n"), 0);
	CHECK(c.port != 1);
	config_free(&c);
	CHECK_EQ(take(&c, "web", "Match final all\nPort 1\n"
				 "Match !canonical all\nPort 2\n"), 0);
	CHECK_EQ(c.port, 2);
	config_free(&c);

	/* An address with a % is no HostName with a token. */
	CHECK_EQ(take(&c, "fe80::1%1", "Match final host fe80::1%*\n"
				       "Port 1\nInclude /none/%h\n"), 0);
	CHECK_EQ(c.port, 1);
	config_free(&c);
}

TEST(keywords)
{
	static const struct {
		const char *text, *err;
	} bad[] = {
		{ "CanonicalizeHostname maybe\n", "yes, no or always" },
		{ "CanonicalDomains\n", "CanonicalDomains needs a value" },
		{ "CanonicalDomains a none\n", "none is not taken here" },
		{ "CanonicalDomains none a\n", "none is not taken here" },
		{ "CanonicalDomains a..b\n", "a..b is not taken here" },
		{ "CanonicalDomains .a\n", ".a is not taken here" },
		{ "CanonicalDomains -a\n", "-a is not taken here" },
		{ "CanonicalDomains a$b\n", "a$b is not taken here" },
		{ "Host x\nCanonicalDomains a/b\n", "a/b is not taken here" },
		{ "CanonicalizePermittedCNAMEs a\n", "a is not taken here" },
		{ "CanonicalizePermittedCNAMEs a:\n", "a: is not taken" },
		{ "CanonicalizePermittedCNAMEs *:* none\n", "none is not" },
		{ "CanonicalizeMaxDots -1\n", "CanonicalizeMaxDots" },
		{ "Match canonical=yes\n", "unknown criterion canonical=yes" },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		CHECK_EQ(take(&c, "h", bad[i].text), -EINVAL);

		if (!strstr(c.err, bad[i].err))
			fprintf(stderr, "%s: %s\n", bad[i].text, c.err);

		CHECK(strstr(c.err, bad[i].err));
		config_free(&c);
	}

	/* The first line that applies, also if it is none. */
	CHECK_EQ(take(&c, "h", "Host x\nCanonicalDomains a\nHost *\n"
			       "CanonicalDomains B_1.c d-e.\n"
			       "CanonicalDomains f\n"), 0);
	CHECK_EQ(c.canonical_domains.n, 2);
	CHECK(!strcmp(c.canonical_domains.item[0], "b_1.c"));
	CHECK(!strcmp(c.canonical_domains.item[1], "d-e"));
	config_free(&c);
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_canonical");

	RUN(domains);
	RUN(aliases);
	RUN(connection);
	RUN(not_found);
	RUN(second);
	RUN(keywords);

	return test_result();
}
