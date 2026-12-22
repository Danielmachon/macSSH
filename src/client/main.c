// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <langinfo.h>
#include <limits.h>
#include <locale.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/config.h"
#include "client/conn.h"
#include "client/explain.h"
#include "client/fwdspec.h"
#include "client/jump.h"
#include "client/knownhosts.h"
#include "client/login.h"
#include "client/prompt.h"
#include "client/session.h"
#include "client/stdiofwd.h"
#include "crypto/crypto.h"
#include "util/log.h"

/* As OpenSSH, 255 for macssh's own failures; 1 is a refusal. */
#define EXIT_REACHED	0
#define EXIT_REFUSED	1
#define EXIT_ERROR	255
/* What a closed stdin, stdout or stderr is opened on. */
#define DEV_NULL	"/dev/null"
/*
 * Options in order; getopt says nothing, so that our messages have our
 * prefix, and gives ':' for one that lacks its argument.
 */
#define SHORT_OPTS	"+:F:hJ:l:o:p:qtTvVW:"
#define DECIMAL		10
#define URI_PREFIX	"ssh://"
/* dbclient's marks in a destination: between hosts, and for a port. */
#define HOP_MARK	','
#define HOPS_MARKS	",^"
/* The codeset of a locale whose text is shown as it is. */
#define UTF8_CODESET	"UTF-8"
#define SSH_DIR		".ssh"

enum {
	OPT_SELFTEST = UCHAR_MAX + 1,
	OPT_PROBE,
};

static const struct option long_opts[] = {
	{ "help", no_argument, NULL, 'h' },
	{ "version", no_argument, NULL, 'V' },
	{ "selftest", no_argument, NULL, OPT_SELFTEST },
	{ "probe", no_argument, NULL, OPT_PROBE },
	{ 0 }
};

/* An -o option, or -p or -J. */
struct opt {
	const char *text;
	unsigned short port;	/* -p's, if not 0 */
	bool jump;		/* text is -J's */
};

/* What the command line asks for. */
struct args {
	bool help, version, selftest, probe;
	int level;		/* an enum log_level, -1 if not given */
	const char *config;	/* -F, NULL for the default file */
	const char *user;	/* -l or user@, whichever came first */
	const char *host;
	struct hostspec dest;	/* the host with jump hosts before it */
	char *jumps;		/* and those */
	char **command;		/* NULL-terminated, maybe empty */
	enum config_tty tty;	/* -t, -tt, -T; unset if none */
	const char *stdio;	/* -W, NULL if not given, and what it says */
	struct fwdspec_end stdio_to;
	/* -o and -p, in their order, the first value of each counting. */
	struct opt *opts;
	size_t n_opts;
};

static void print_usage(FILE *f)
{
	fprintf(f, "usage: macssh [-qtTv] [-F file] [-J jump] [-l user] "
		"[-o option] [-p port] [--probe] [user@]host [command]\n"
		"       macssh [-qvT] [-F file] [-J jump] [-l user] "
		"[-o option] [-p port] -W host:port [user@]host\n"
		"       macssh [-h] [-V] [--selftest]\n");
}

/* What went wrong in a self-test: -EDOM is a wrong answer. */
static const char *selftest_error(int err)
{
	return err == -EDOM ? "wrong answer" : strerror(-err);
}

/* Name the self-tests that failed. */
static void log_selftest_failures(void)
{
	for (size_t i = 0; i < crypto_selftest_count(); i++) {
		int err = crypto_selftest_result(i, NULL);

		if (err)
			log_err("self-test %s failed: %s",
				crypto_selftest_name(i), selftest_error(err));
	}
}

/* Say why the crypto library cannot be used. */
static void log_crypto_error(int err)
{
	switch (err) {
	case -ENOTSUP:
		log_err("%s lacks what macssh needs: OpenSSL 3.5 or newer with "
			"ML-KEM-768, X25519, ML-DSA-44, Ed25519, AES-256-GCM "
			"and ChaCha20-Poly1305", crypto_version());
		break;
	case -EDOM:
		log_selftest_failures();
		log_err("the crypto self-tests failed, so %s cannot be "
			"trusted; refusing to start", crypto_version());
		break;
	default:
		log_err("cannot set up %s: %s", crypto_version(),
			strerror(-err));
		break;
	}
}

/*
 * Set up the crypto library, which runs the self-tests. macssh must not
 * go on if this fails.
 */
static int crypto_start(void)
{
	int err = crypto_init();

	if (err)
		log_crypto_error(err);

	return err;
}

/* Every self-test with its result and time. */
static int run_selftest(void)
{
	size_t passed = 0, n = crypto_selftest_count();
	int err = crypto_init();
	uint64_t total = 0;

	printf("macssh %s, %s\n", MACSSH_VERSION, crypto_version());

	/* -EDOM is a failed self-test, which the list below names. */
	if (err && err != -EDOM) {
		log_crypto_error(err);
		return EXIT_FAILURE;
	}

	for (size_t i = 0; i < n; i++) {
		uint64_t ns;
		int ret;

		ret = crypto_selftest_result(i, &ns);

		total += ns;

		if (!ret)
			passed++;

		printf("  %-4s  %-26s %8.3f ms%s%s\n", ret ? "FAIL" : "ok",
		       crypto_selftest_name(i), ns / 1e6, ret ? "  " : "",
		       ret ? selftest_error(ret) : "");
	}

	printf("%zu of %zu self-tests passed in %.3f ms\n", passed, n,
	       total / 1e6);

	if (err)
		log_crypto_error(err);

	crypto_exit();

	return err ? EXIT_FAILURE : EXIT_SUCCESS;
}

/* Keep -p @s as a Port option, if it is a port number. */
static int add_port(struct args *a, const char *s)
{
	unsigned long port;
	char *end;

	errno = 0;
	port = strtoul(s, &end, DECIMAL);
	if (*s < '0' || *s > '9' || *end || errno || !port ||
	    port > CONFIG_PORT_MAX) {
		log_err("bad port '%s'", s);
		return -EINVAL;
	}

	a->opts[a->n_opts++].port = port;

	return 0;
}

/* Keep -J @s, among the -o options as ProxyJump. */
static int add_jump(struct args *a, const char *s)
{
	for (size_t i = 0; i < a->n_opts; i++) {
		if (a->opts[i].jump) {
			log_err("jump hosts are given twice: name them all in "
				"one -J, with commas between");
			return -EINVAL;
		}
	}

	a->opts[a->n_opts].text = s;
	a->opts[a->n_opts++].jump = true;

	return 0;
}

/* Keep -W @s: a host and port, or a Unix socket's path. */
static int set_stdio(struct args *a, const char *s)
{
	struct fwdspec f;
	int err;

	if (a->stdio) {
		log_err("-W is given twice, but there is one stdin and stdout");
		return -EINVAL;
	}

	/* As OpenSSH: a listening end, as -D takes, is where to connect. */
	err = fwdspec_parse(&f, s, FWDSPEC_DYNAMIC, NULL);
	if (!err && !f.listen.path[0] && !f.listen.host[0])
		err = -EINVAL;

	if (err) {
		log_err("bad -W '%s': %s", s, err == -EINVAL ?
			"give host:port, [IPv6 address]:port or the path of a "
			"Unix socket" : strerror(-err));
		return err;
	}

	a->stdio = s;
	a->stdio_to = f.listen;

	return 0;
}

/* Take the options from @argv[1] on: the index of the first other. */
static int parse_opts(int argc, char **argv, struct args *a)
{
	int c;

	/* From the start: this is also run on what follows the host. */
	optind = 0;

	while ((c = getopt_long(argc, argv, SHORT_OPTS, long_opts, NULL)) !=
	       -1) {
		switch (c) {
		case 'F':
			a->config = optarg;
			break;
		case 'h':
			a->help = true;
			break;
		case 'J':
			if (add_jump(a, optarg))
				return -EINVAL;
			break;
		case 'l':
			if (!a->user)
				a->user = optarg;
			break;
		case 'o':
			a->opts[a->n_opts++].text = optarg;
			break;
		case 'p':
			if (add_port(a, optarg))
				return -EINVAL;
			break;
		case 'q':
			a->level = LOG_ERR;
			break;
		/* As OpenSSH: -t asks for a pty, -tt even without a tty. */
		case 't':
			a->tty = a->tty == CONFIG_TTY_YES ? CONFIG_TTY_FORCE :
							    CONFIG_TTY_YES;
			break;
		case 'T':
			a->tty = CONFIG_TTY_NO;
			break;
		case 'v':
			if (a->level < LOG_DEBUG)
				a->level = LOG_DEBUG;
			else
				a->level = LOG_TRACE;
			break;
		case 'V':
			a->version = true;
			break;
		case 'W':
			if (set_stdio(a, optarg))
				return -EINVAL;
			break;
		case OPT_SELFTEST:
			a->selftest = true;
			break;
		case OPT_PROBE:
			a->probe = true;
			break;
		case ':':
			log_err("option -%c needs an argument", optopt);
			return -EINVAL;
		default:
			/*
			 * A short one getopt does not know is in optopt,
			 * negative past 127 where char is signed; for a
			 * long one, optind has gone past it.
			 */
			if (optopt && optopt <= UCHAR_MAX &&
			    !strchr(SHORT_OPTS, optopt))
				log_err("unknown option -%c", optopt);
			else
				log_err("unknown option %s", argv[optind - 1]);

			return -EINVAL;
		}
	}

	return optind;
}

/*
 * Take @dest apart, which has jump hosts before the host as dbclient
 * takes them, or a port. If @user is not NULL, it is the part before the
 * last @, which scp and rsync give with -l.
 */
static int set_hops(struct args *a, const char *dest, const char *user)
{
	const char *why = "";
	char *all = NULL;
	int err;

	if (user && asprintf(&all, "%s@%s", user, dest) < 0)
		return -ENOMEM;

	err = hostspec_hops(&a->dest, all ? all : dest, &a->jumps, &why);
	if (err)
		log_err("%s: %s", all ? all : dest,
			err == -EINVAL ? why : strerror(-err));

	free(all);

	if (err)
		return err;

	a->host = a->dest.host;

	if (!a->user || user)
		a->user = a->dest.user;

	if (a->dest.port)
		a->opts[a->n_opts++].port = a->dest.port;

	return a->jumps ? add_jump(a, a->jumps) : 0;
}

/* The host at @dest, and the user if one is named and -l named none. */
static int set_host(struct args *a, char *dest)
{
	char *at = strrchr(dest, '@');

	if (!strncmp(dest, URI_PREFIX, strlen(URI_PREFIX))) {
		log_err("%s: ssh:// URIs are not taken; give [user@]host, and "
			"-p for the port", dest);
		return -EINVAL;
	}

	if (a->user && strchr(a->user, HOP_MARK) && strchr(a->user, '@'))
		return set_hops(a, dest, a->user);

	if (strpbrk(dest, HOPS_MARKS))
		return set_hops(a, dest, NULL);

	if (at == dest)
		return -EINVAL;

	if (at) {
		*at = '\0';

		if (!a->user)
			a->user = dest;

		dest = at + 1;
	}

	a->host = dest;

	return *dest ? 0 : -EINVAL;
}

/*
 * As OpenSSH takes them: options, [user@]host, more options unless
 * "--" came before the host, and the command.
 */
static int parse_args(int argc, char **argv, struct args *a)
{
	int i = parse_opts(argc, argv, a);
	bool ended;

	if (i < 0)
		return i;

	if (a->help || a->version || a->selftest)
		return 0;

	if (i == argc)
		return -EINVAL;

	ended = !strcmp(argv[i - 1], "--");

	if (set_host(a, argv[i]))
		return -EINVAL;

	if (!ended && i + 1 < argc) {
		/* Messages name argv[0]: macssh, not the host. */
		char *host = argv[i];
		int n;

		argv[i] = argv[0];
		n = parse_opts(argc - i, argv + i, a);
		argv[i] = host;

		if (n < 0)
			return n;

		i += n - 1;
	}

	a->command = argv + i + 1;
	if ((a->probe || a->stdio) && *a->command) {
		log_err("%s runs no command", a->probe ? "--probe" : "-W");
		return -EINVAL;
	}

	if (a->probe && a->stdio) {
		log_err("--probe connects to the host alone, so it takes no "
			"-W");
		return -EINVAL;
	}

	return 0;
}

/*
 * The user's home directory and login name. $HOME is the user's to
 * set, as for git, if it is theirs: under sudo -E it is another user's,
 * and their known_hosts must not be written as root. Otherwise it is
 * the home OpenSSH takes, the password file's.
 */
static int find_user(struct config_source *src)
{
	struct passwd *pw = getpwuid(getuid());
	struct stat st;

	if (!pw) {
		log_err("no user exists for uid %lu", (unsigned long)getuid());
		return -ENOENT;
	}

	src->login = pw->pw_name;
	src->home = getenv("HOME");
	if (!src->home || *src->home != '/' || stat(src->home, &st) ||
	    st.st_uid != getuid())
		src->home = pw->pw_dir;

	return 0;
}

/* Give @cfg the option @o: 0, or an error, which is said. */
static int set_opt(struct config *cfg, const struct opt *o)
{
	char line[CONFIG_LINE_MAX];
	const char *text = o->text;
	int n = 0, err;

	/* As OpenSSH: after it, a ProxyCommand would be passed over. */
	if (o->jump && (cfg->proxy_set || cfg->jump_none)) {
		log_err("-J after another way to the host, a ProxyCommand or "
			"ProxyJump: only one can lead there");
		return -EINVAL;
	}

	if (o->port)
		n = snprintf(line, sizeof(line), "Port %hu", o->port);
	else if (o->jump)
		n = snprintf(line, sizeof(line), "ProxyJump %s", o->text);

	if (n < 0 || (size_t)n >= sizeof(line)) {
		log_err("-J: %s", strerror(E2BIG));
		return -E2BIG;
	}

	if (n)
		text = line;

	err = config_option(cfg, text);
	if (err)
		log_err("-o %s: %s", text, config_strerror(cfg, err));

	return err;
}

/* The configuration for the host: options first, then the file. */
static int setup(struct config *cfg, const struct args *a,
		 const struct config_source *src)
{
	int err;

	for (size_t i = 0; i < a->n_opts; i++) {
		err = set_opt(cfg, &a->opts[i]);
		if (err)
			return err;
	}

	err = config_load(cfg, src, a->host, a->user);
	if (err)
		log_err("%s", config_strerror(cfg, err));

	return err;
}

/* Print the known_hosts line for the key the server proved it holds. */
static int print_line(const struct conn *c)
{
	char line[KH_ENTRY_MAX];
	int err;

	err = kh_entry(line, c->name, c->host_pub, c->cfg->hash_known_hosts);
	if (!err && (printf("%s\n", line) < 0 || fflush(stdout)))
		err = -EIO;

	if (err)
		log_err("cannot print the known_hosts line: %s",
			strerror(-err));

	return err;
}

/* Whether to ask for a pty, as OpenSSH decides. */
static bool want_tty(enum config_tty mode, bool command)
{
	bool tty = isatty(STDIN_FILENO);

	if (mode == CONFIG_TTY_YES && !tty)
		log_warn("no pty is asked for, as stdin is not a terminal");

	switch (mode) {
	case CONFIG_TTY_FORCE:
		return true;
	case CONFIG_TTY_YES:
		return tty;
	case CONFIG_TTY_NO:
		return false;
	default:
		return tty && !command;
	}
}

/* The command's words, joined by spaces as OpenSSH joins them. */
static char *join(char **words)
{
	size_t len = 0;
	char *s;

	if (!*words)
		return NULL;

	for (char **w = words; *w; w++)
		len += strlen(*w) + 1;

	s = malloc(len);
	if (!s)
		return NULL;

	s[0] = '\0';

	for (char **w = words; *w; w++) {
		if (w != words)
			strcat(s, " ");

		strcat(s, *w);
	}

	return s;
}

/* -W, which has no session: the exit status. */
static int forward(struct conn *c, const struct args *a)
{
	const struct stdiofwd_opts o = {
		.to = &a->stdio_to,
		.in = STDIN_FILENO, .out = STDOUT_FILENO, .err = STDERR_FILENO,
	};

	return stdiofwd_run(c, &o);
}

/* The session: the exit status. */
static int session(struct conn *c, const struct args *a)
{
	enum config_tty mode = a->tty ? a->tty : c->cfg->request_tty;
	struct session_opts o = {
		.in = STDIN_FILENO, .out = STDOUT_FILENO, .err = STDERR_FILENO,
	};
	char *command;
	int ret;

	command = join(a->command);
	if (*a->command && !command) {
		log_err("%s", strerror(ENOMEM));
		return EXIT_ERROR;
	}

	o.command = command;
	o.tty = want_tty(mode, command);
	ret = session_run(c, &o);
	free(command);

	return ret;
}

/* Connect as @a asks, and say what came of it. Returns the exit code. */
static int run(const struct args *a)
{
	struct conn_opts o = { .probe = a->probe, .tty = PROMPT_TTY };
	struct config_source src = { .file = a->config };
	struct jump_opts jo = { .src = &src };
	int err, n, ret = EXIT_ERROR;
	char ssh_dir[PATH_MAX];
	struct jump *j = NULL;
	struct config cfg;
	struct conn c;

	config_init(&cfg);

	if (find_user(&src))
		goto out;

	n = snprintf(ssh_dir, sizeof(ssh_dir), "%s/%s", src.home, SSH_DIR);
	if (n < 0 || (size_t)n >= sizeof(ssh_dir)) {
		log_err("%s: %s", src.home, strerror(ENAMETOOLONG));
		goto out;
	}

	o.ssh_dir = ssh_dir;

	if (setup(&cfg, a, &src))
		goto out;

	if (a->level < 0)
		log_set_level(cfg.log_level);

	jo.conn = o;
	err = jump_open(&j, &cfg, a->host, &jo, &o.transport);
	if (err) {
		if (jump_refused(j))
			ret = EXIT_REFUSED;

		goto out;
	}

	err = conn_open(&c, &cfg, &o);
	if (!err)
		err = conn_keyed(&c);

	if (err) {
		conn_explain(&c, err);
		if (conn_refused(&c, err))
			ret = EXIT_REFUSED;
	} else {
		conn_verdict(&c);

		if (a->probe)
			ret = print_line(&c) ? EXIT_ERROR : EXIT_REACHED;
		else if (login_explained(&c))
			ret = EXIT_ERROR;
		else
			ret = a->stdio ? forward(&c, a) : session(&c, a);
	}

	conn_close(&c);

out:
	jump_close(j);
	config_free(&cfg);

	return ret;
}

/*
 * Whether the locale's codeset is UTF-8, so that text from servers in
 * it can be shown as it is, as OpenSSH shows it. The locale is put back
 * to "C" after, so that nothing else depends on it.
 */
static bool utf8_locale(void)
{
	bool utf8 = false;

	if (setlocale(LC_CTYPE, ""))
		utf8 = !strcmp(nl_langinfo(CODESET), UTF8_CODESET);

	setlocale(LC_CTYPE, "C");

	return utf8;
}

/*
 * As OpenSSH: stdin, stdout and stderr open, on /dev/null where they
 * were closed, so that nothing we open takes their place, which would
 * send our messages into the connection or a file.
 */
static int open_std_fds(void)
{
	for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++) {
		if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF)
			continue;

		/* The lowest free descriptor: this one. */
		if (open(DEV_NULL, O_RDWR) < 0)
			return -errno;
	}

	return 0;
}

int main(int argc, char **argv)
{
	struct args a = { .level = -1 };
	int ret = EXIT_ERROR;

	if (open_std_fds())
		return EXIT_ERROR;

	log_set_utf8(utf8_locale());

	/*
	 * A pipe whose reader is gone, the ProxyCommand's or stdout's,
	 * is an error to handle, not a reason to die without a word.
	 */
	signal(SIGPIPE, SIG_IGN);

	/* No more options than arguments, but the host can name two. */
	a.opts = calloc(argc + 1, sizeof(*a.opts));
	if (!a.opts) {
		log_err("%s", strerror(ENOMEM));
		return EXIT_ERROR;
	}

	if (parse_args(argc, argv, &a)) {
		print_usage(stderr);
	} else if (a.help) {
		print_usage(stdout);
		ret = EXIT_SUCCESS;
	} else if (a.version) {
		printf("macssh %s\n", MACSSH_VERSION);
		ret = EXIT_SUCCESS;
	} else if (a.selftest) {
		ret = run_selftest();
	} else {
		if (a.level >= 0)
			log_set_level(a.level);

		if (!crypto_start()) {
			ret = run(&a);
			crypto_exit();
		}
	}

	free(a.opts);
	free(a.jumps);
	hostspec_free(&a.dest);

	return ret;
}
