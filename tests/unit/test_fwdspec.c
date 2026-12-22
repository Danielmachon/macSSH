// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "client/fwdspec.h"
#include "test.h"
#include "util/mem.h"

/*
 * Each spec with what OpenSSH 10.6p2's ssh -G prints for it, in its
 * form: "listen connect", or "listen" for SOCKS; NULL where both
 * refuse it. Each end is a path, a port alone, or [host]:port.
 */
struct sample {
	enum fwdspec_kind kind;
	const char *spec, *want;
};

static const struct sample samples[] = {
	{ FWDSPEC_LOCAL, "8080:example.com:80", "8080 [example.com]:80" },
	{ FWDSPEC_LOCAL, "localhost:8080:example.com:80",
	  "[localhost]:8080 [example.com]:80" },
	{ FWDSPEC_LOCAL, ":8080:example.com:80", "[]:8080 [example.com]:80" },
	{ FWDSPEC_LOCAL, "*:8080:example.com:80",
	  "[*]:8080 [example.com]:80" },
	{ FWDSPEC_LOCAL, "[::1]:8080:[2001:db8::1]:443",
	  "[::1]:8080 [2001:db8::1]:443" },
	{ FWDSPEC_LOCAL, "8080:/run/sock", "8080 /run/sock" },
	{ FWDSPEC_LOCAL, "/tmp/l:/run/sock", "/tmp/l /run/sock" },
	{ FWDSPEC_LOCAL, "/tmp/l:example.com:22", "/tmp/l [example.com]:22" },
	{ FWDSPEC_LOCAL, "h:8080:/run/sock", "[h]:8080 /run/sock" },
	{ FWDSPEC_LOCAL, "0:h:80", NULL },
	{ FWDSPEC_LOCAL, "8080:h:0", NULL },
	{ FWDSPEC_LOCAL, "8080:h", NULL },
	{ FWDSPEC_LOCAL, "8080", NULL },
	{ FWDSPEC_LOCAL, "", NULL },
	{ FWDSPEC_LOCAL, "8080:h:80:x", NULL },
	{ FWDSPEC_LOCAL, "8080:h:80:", "8080 [h]:80" },
	{ FWDSPEC_LOCAL, "a:1:h:80:", "[a]:1 [h]:80" },
	{ FWDSPEC_LOCAL, "a:1:h:80:x", NULL },
	{ FWDSPEC_LOCAL, "a:1:h:80::", NULL },
	{ FWDSPEC_LOCAL, "[a]:1:[h]:80", "[a]:1 [h]:80" },
	{ FWDSPEC_LOCAL, "http:h:https", "80 [h]:443" },
	{ FWDSPEC_LOCAL, "8080:h:nosuchservice", NULL },
	{ FWDSPEC_LOCAL, "8080:a\\:b:80", "8080 [a:b]:80" },
	{ FWDSPEC_LOCAL, "8080:a\\/b:80", "8080 [a/b]:80" },
	{ FWDSPEC_LOCAL, "8080:a\\\\b:80", "8080 [a\\b]:80" },
	{ FWDSPEC_LOCAL, "8080:[a:b", NULL },
	{ FWDSPEC_LOCAL, "8080:[a]b:80", NULL },
	{ FWDSPEC_LOCAL, "[a]1:h:80", NULL },
	{ FWDSPEC_LOCAL, "8080:h:80\\", NULL },
	{ FWDSPEC_LOCAL, "  8080:h:80", "8080 [h]:80" },
	{ FWDSPEC_LOCAL, "8080:h:65536", NULL },
	{ FWDSPEC_LOCAL, "8080:h:65535", "8080 [h]:65535" },
	{ FWDSPEC_DYNAMIC, "1080", "1080" },
	{ FWDSPEC_DYNAMIC, "localhost:1080", "[localhost]:1080" },
	{ FWDSPEC_DYNAMIC, "[::1]:1080", "[::1]:1080" },
	{ FWDSPEC_DYNAMIC, "/tmp/socks", "/tmp/socks" },
	{ FWDSPEC_DYNAMIC, "0", NULL },
	{ FWDSPEC_DYNAMIC, "1080:h:80", NULL },
	{ FWDSPEC_REMOTE, "8080:localhost:80", "8080 [localhost]:80" },
	{ FWDSPEC_REMOTE, "0:localhost:80", "0 [localhost]:80" },
	{ FWDSPEC_REMOTE, ":0:h:80", "[]:0 [h]:80" },
	{ FWDSPEC_REMOTE, "/tmp/remote:localhost:80",
	  "/tmp/remote [localhost]:80" },
	{ FWDSPEC_REMOTE, "/tmp/r:/tmp/l", "/tmp/r /tmp/l" },
	{ FWDSPEC_REMOTE, "8080:/tmp/l", "8080 /tmp/l" },
	{ FWDSPEC_REMOTE, "8080", NULL },
	{ FWDSPEC_REMOTE_DYNAMIC, "8080", "8080" },
	{ FWDSPEC_REMOTE_DYNAMIC, "0", "0" },
	{ FWDSPEC_REMOTE_DYNAMIC, "*:8080", "[*]:8080" },
	{ FWDSPEC_REMOTE_DYNAMIC, "8080:h:80", NULL },
};

/*
 * Taken by OpenSSH, refused here on purpose: a path where a host goes
 * (OpenSSH connects to a host called "/b"), an empty host to connect
 * to, a signed port, a last field that is a lone backslash (OpenSSH
 * drops it), a target for -D (OpenSSH makes it -L), and remote SOCKS
 * on a Unix socket (OpenSSH cannot serve it).
 */
static const struct sample stricter[] = {
	{ FWDSPEC_LOCAL, "/a:/b:80", NULL },
	{ FWDSPEC_LOCAL, "8080:/b:80", NULL },
	{ FWDSPEC_LOCAL, "8080::80", NULL },
	{ FWDSPEC_LOCAL, "a:8080::80", NULL },
	{ FWDSPEC_LOCAL, "+80:h:80", NULL },
	{ FWDSPEC_DYNAMIC, "80:\\", NULL },
	{ FWDSPEC_DYNAMIC, "8080:/tmp/x", NULL },
	{ FWDSPEC_DYNAMIC, "/a:80", NULL },
	{ FWDSPEC_REMOTE_DYNAMIC, "/tmp/remote", NULL },
};

static void put_end(char *out, size_t size, const struct fwdspec_end *e)
{
	size_t n = strlen(out);

	if (e->path[0])
		snprintf(out + n, size - n, "%s", e->path);
	else if (!e->has_host)
		snprintf(out + n, size - n, "%u", e->port);
	else
		snprintf(out + n, size - n, "[%s]:%u", e->host, e->port);
}

/* @f as ssh -G prints it. */
static void as_openssh(char *out, size_t size, const struct fwdspec *f)
{
	out[0] = '\0';
	put_end(out, size, &f->listen);

	if (fwdspec_dynamic(f->kind))
		return;

	strncat(out, " ", size - strlen(out) - 1);
	put_end(out, size, &f->connect);
}

static int check_sample(const struct sample *s)
{
	char got[FWDSPEC_TEXT_SIZE], text[FWDSPEC_TEXT_SIZE], *small;
	const char *why = NULL;
	struct fwdspec f, g;
	int err, n;

	err = fwdspec_parse(&f, s->spec, s->kind, &why);

	if (!s->want) {
		if (err != -EINVAL || !why) {
			fprintf(stderr, "taken: %s\n", s->spec);
			return 1;
		}

		return 0;
	}

	if (err) {
		fprintf(stderr, "refused: %s: %s\n", s->spec, why);
		return 1;
	}

	as_openssh(got, sizeof(got), &f);

	if (strcmp(got, s->want)) {
		fprintf(stderr, "%s: got %s, want %s\n", s->spec, got,
			s->want);
		return 1;
	}

	/* What is written reads back the same. */
	n = fwdspec_format(&f, text, sizeof(text));
	if (n < 0 || fwdspec_parse(&g, text, s->kind, NULL) ||
	    !fwdspec_equal(&f, &g)) {
		fprintf(stderr, "%s: written as %s, read back otherwise\n",
			s->spec, text);
		return 1;
	}

	/* With no room for the NUL, nothing is written past the end. */
	small = malloc(n);
	if (!small || fwdspec_format(&f, small, n) != -ENOSPC) {
		fprintf(stderr, "%s: written into %d bytes\n", s->spec, n);
		free(small);
		return 1;
	}

	free(small);

	return 0;
}

TEST(as_openssh_takes_them)
{
	int bad = 0;

	for (size_t i = 0; i < ARRAY_SIZE(samples); i++)
		bad += check_sample(&samples[i]);

	CHECK_EQ(bad, 0);
}

TEST(stricter_than_openssh)
{
	int bad = 0;

	for (size_t i = 0; i < ARRAY_SIZE(stricter); i++)
		bad += check_sample(&stricter[i]);

	CHECK_EQ(bad, 0);
}

/* The longest host and path are taken; one more is not. */
TEST(limits)
{
	char host[FWDSPEC_HOST_MAX + 2], path[FWDSPEC_PATH_MAX + 2];
	char spec[2 * FWDSPEC_HOST_MAX + sizeof("1:x:2")];
	struct fwdspec f;

	memset(host, 'h', sizeof(host) - 1);
	host[sizeof(host) - 1] = '\0';
	snprintf(spec, sizeof(spec), "1:%s:2", host);
	CHECK_EQ(fwdspec_parse(&f, spec, FWDSPEC_LOCAL, NULL), -EINVAL);
	snprintf(spec, sizeof(spec), "1:%s:2", host + 1);
	CHECK_EQ(fwdspec_parse(&f, spec, FWDSPEC_LOCAL, NULL), 0);
	CHECK_EQ(strlen(f.connect.host), FWDSPEC_HOST_MAX);
	snprintf(spec, sizeof(spec), "%s:1", host);
	CHECK_EQ(fwdspec_parse(&f, spec, FWDSPEC_DYNAMIC, NULL), -EINVAL);

	memset(path, 'p', sizeof(path) - 1);
	path[0] = '/';
	path[sizeof(path) - 1] = '\0';
	snprintf(spec, sizeof(spec), "%s:h:2", path);
	CHECK_EQ(fwdspec_parse(&f, spec, FWDSPEC_LOCAL, NULL), -EINVAL);
	snprintf(spec, sizeof(spec), "1:%s", path);
	CHECK_EQ(fwdspec_parse(&f, spec, FWDSPEC_REMOTE, NULL), -EINVAL);
	path[1] = '/';
	snprintf(spec, sizeof(spec), "1:%s", path + 1);
	CHECK_EQ(fwdspec_parse(&f, spec, FWDSPEC_REMOTE, NULL), 0);
	CHECK_EQ(strlen(f.connect.path), FWDSPEC_PATH_MAX);
}

/*
 * Ends that need escapes to be written: colons, backslashes, slashes in
 * hosts, brackets and blanks where they would start something.
 */
TEST(written_back_with_escapes)
{
	static const char *const hosts[] = {
		"a:b", "a/b", "a\\b", "[x", "x]", "a]:b", "a]:/b", " x",
		"[a:b", "", "::1", "a\\:b/",
	};
	static const char *const paths[] = {
		"/a:b", "/a]:b", "/a\\b", "[/x", " /x", "/[x]:y",
	};
	char text[FWDSPEC_TEXT_SIZE];
	struct fwdspec f, g;
	int bad = 0;

	for (size_t i = 0; i < ARRAY_SIZE(hosts); i++) {
		memset(&f, 0, sizeof(f));
		f.kind = FWDSPEC_REMOTE;
		f.listen.has_host = true;
		strcpy(f.listen.host, hosts[i]);
		f.listen.port = 1;
		strcpy(f.connect.host, hosts[i][0] ? hosts[i] : "h");
		f.connect.has_host = true;
		f.connect.port = 2;

		if (fwdspec_format(&f, text, sizeof(text)) < 0 ||
		    fwdspec_parse(&g, text, f.kind, NULL) ||
		    !fwdspec_equal(&f, &g)) {
			fprintf(stderr, "host %s: written as %s\n", hosts[i],
				text);
			bad++;
		}
	}

	for (size_t i = 0; i < ARRAY_SIZE(paths); i++) {
		memset(&f, 0, sizeof(f));
		f.kind = FWDSPEC_LOCAL;
		strcpy(f.listen.path, paths[i]);
		strcpy(f.connect.path, paths[i]);

		if (fwdspec_format(&f, text, sizeof(text)) < 0 ||
		    fwdspec_parse(&g, text, f.kind, NULL) ||
		    !fwdspec_equal(&f, &g)) {
			fprintf(stderr, "path %s: written as %s\n", paths[i],
				text);
			bad++;
		}
	}

	CHECK_EQ(bad, 0);
	CHECK_EQ(fwdspec_format(&f, text, 3), -ENOSPC);
	CHECK_EQ(fwdspec_format(&f, text, 0), -ENOSPC);
}

/* What a refusal says, for the checks that differ only there. */
TEST(reasons)
{
	static const struct {
		enum fwdspec_kind kind;
		const char *spec, *why;
	} reasons[] = {
		{ FWDSPEC_LOCAL, "8080", "no target to connect to" },
		{ FWDSPEC_LOCAL, "8080::80", "no host to connect to" },
		{ FWDSPEC_LOCAL, "8080:h:0", "no port to connect to" },
		{ FWDSPEC_LOCAL, "8080:h:80\\", "a backslash at the end" },
		{ FWDSPEC_LOCAL, "8080:[h:80", "a [ without its ] at the end "
		  "of the field" },
		{ FWDSPEC_LOCAL, "a:1:h:80:x", "more than four fields" },
		{ FWDSPEC_LOCAL, "0:h:80", "port 0, for the server to choose, "
		  "is only for -R" },
		{ FWDSPEC_DYNAMIC, "1:h:2", "a SOCKS forward takes [bind:]port "
		  "or a path" },
	};
	struct fwdspec f;
	const char *why;
	int bad = 0;

	for (size_t i = 0; i < ARRAY_SIZE(reasons); i++) {
		why = NULL;
		if (fwdspec_parse(&f, reasons[i].spec, reasons[i].kind,
				  &why) != -EINVAL ||
		    !why || strcmp(why, reasons[i].why)) {
			fprintf(stderr, "%s: %s\n", reasons[i].spec,
				why ? why : "taken");
			bad++;
		}
	}

	CHECK_EQ(bad, 0);
}

TEST(equal)
{
	struct fwdspec a, b;

	CHECK_EQ(fwdspec_parse(&a, "8080:h:80", FWDSPEC_LOCAL, NULL), 0);
	CHECK_EQ(fwdspec_parse(&b, "8080:h:80", FWDSPEC_LOCAL, NULL), 0);
	CHECK(fwdspec_equal(&a, &b));
	CHECK_EQ(fwdspec_parse(&b, "8080:h:80", FWDSPEC_REMOTE, NULL), 0);
	CHECK(!fwdspec_equal(&a, &b));
	CHECK_EQ(fwdspec_parse(&b, ":8080:h:80", FWDSPEC_LOCAL, NULL), 0);
	CHECK(!fwdspec_equal(&a, &b));
	CHECK_EQ(fwdspec_parse(&b, "8080:h:81", FWDSPEC_LOCAL, NULL), 0);
	CHECK(!fwdspec_equal(&a, &b));
	CHECK_EQ(fwdspec_parse(&a, "/a:h:80", FWDSPEC_LOCAL, NULL), 0);
	CHECK_EQ(fwdspec_parse(&b, "/b:h:80", FWDSPEC_LOCAL, NULL), 0);
	CHECK(!fwdspec_equal(&a, &b));
	CHECK_EQ(fwdspec_parse(&a, "1080", FWDSPEC_DYNAMIC, NULL), 0);
	CHECK_EQ(fwdspec_parse(&b, "1080", FWDSPEC_DYNAMIC, NULL), 0);
	CHECK(fwdspec_equal(&a, &b));
}

int main(void)
{
	RUN(as_openssh_takes_them);
	RUN(stricter_than_openssh);
	RUN(limits);
	RUN(written_back_with_escapes);
	RUN(reasons);
	RUN(equal);

	return test_result();
}
