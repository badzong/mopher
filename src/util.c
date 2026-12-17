#include <config.h>

#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <stdio.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/time.h>
#include <pwd.h>
#include <grp.h>
#include <ctype.h>

#include <limits.h>
#include <time.h>
#include <log.h>

#define ADDR6_LEN 16
#define ADDR6_STRLEN INET6_ADDRSTRLEN
#define BUFLEN 1024

char *
util_strdupenc(const char *src, const char *encaps)
{
	char *dup;
	size_t len;

	if (src == NULL || encaps == NULL) {
		return NULL;
	}

	len = strlen(src);

	/*
	 * No encapsulation found.
	 */
	if (len < 2 || strlen(encaps) < 2 ||
	    !(src[0] == encaps[0] && src[len - 1] == encaps[1])) {
		return strdup(src);
	}

	if ((dup = strdup(src + 1)) == NULL) {
		log_sys_warning("util_strdupenc: strdup");
		return NULL;
	}

	dup[len - 2] = 0;

	return dup;
}

int
util_quote(char *buffer, int size, char *str, char *quotes)
{
	size_t len, qlen;
	char start = 0;
	char end = 0;

	if (buffer == NULL || str == NULL || quotes == NULL || size <= 0)
	{
		return -1;
	}

	qlen = strlen(quotes);
	if (qlen == 0)
	{
		log_error("util_quote: empty quote specification");
		return -1;
	}
	else if (qlen == 1)
	{
		start = end = quotes[0];
	}
	else
	{
		start = quotes[0];
		end = quotes[1];
	}

	if (strchr(str, start) || strchr(str, end))
	{
		log_error("util_quote: string contains quote character");
		return -1;
	}

	len = strlen(str);
	if (len + 3 > (size_t) size)
	{
		log_error("util_quote: buffer exhausted");
		return -1;
	}

	buffer[0] = start;
	memcpy(buffer + 1, str, len);
	buffer[len + 1] = end;
	buffer[len + 2] = 0;

	return 0;
}


int
util_strmail(char *buffer, int size, const char *src)
{
	char *start, *end;
	int len;

	if (src == NULL)
	{
		return -1;
	}

	start = strchr(src, '<');
	if (start == NULL)
	{
		return -1;
	}

	end = strchr(start, '>');
	if (end == NULL)
	{
		return -1;
	}

	/*
	 * end - start - '<' - '>' + '\0'
	 */ 
	len = end - start - 1;

	if (len >= size)
	{
		return -1;
	}

	/*
	 * Check for <>
	 */
	if (len > 0)
	{
		strncpy(buffer, start + 1, len);
	}

	buffer[len] = 0;

	return len; 
}


int
util_strdomain(char *buffer, int size, const char *src)
{
	const char *start;
	size_t len;

	if (buffer == NULL || src == NULL || size <= 0)
	{
		return -1;
	}

	start = strrchr(src, '@');
	if (start == NULL)
	{
		buffer[0] = 0;
		return 0;
	}

	start += 1;

	len = strlen(start);
	if (len >= (size_t) size)
	{
		return -1;
	}

	memcpy(buffer, start, len + 1);

	return (int) len; 
}


struct sockaddr_storage*
util_strtoaddr(const char *str)
{
	struct sockaddr_storage *ss;
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;

	if (str == NULL)
	{
		return NULL;
	}

	if((ss = (struct sockaddr_storage *)
		calloc(1, sizeof(struct sockaddr_storage))) == NULL)
	{
		return NULL;
	}

	sin = (struct sockaddr_in *) ss;
	sin6 = (struct sockaddr_in6 *) ss;

	if (inet_pton(AF_INET, str, &sin->sin_addr) == 1)
	{
		ss->ss_family = AF_INET;
	}
	else if (inet_pton(AF_INET6, str, &sin6->sin6_addr) == 1)
	{
		ss->ss_family = AF_INET6;
	}
	else
	{
		log_error("util_strtoaddr: bad address string: %s", str);
		free(ss);
		return NULL;
	}

	return ss;
}

char *
util_addrtostr(struct sockaddr_storage *ss)
{
	char addr[ADDR6_STRLEN];
	char *paddr;
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;
	const char *p;

	if (ss == NULL)
	{
		// CAVEAT: Need to strdup here. String is freed later.
		return strdup("(null)");
	}

	sin = (struct sockaddr_in *) ss;
	sin6 = (struct sockaddr_in6 *) ss;

	switch(ss->ss_family)
	{
	case AF_INET6:
		p = inet_ntop(AF_INET6, &sin6->sin6_addr, addr, sizeof(addr));
		break;

	case AF_INET:
		p = inet_ntop(AF_INET, &sin->sin_addr, addr, sizeof(addr));
		break;

	case AF_UNIX:
		p = "unix domain socket";
		break;

	default:
		log_error("util_addrtostr: bad address family: %d",
			ss->ss_family);
		return NULL;
	}

	if (p == NULL) {
		log_error("util_addrtostr: inet_ntop");
		return NULL;
	}

	paddr = strdup(p);
	if (paddr == NULL) {
		log_sys_error("util_addrtostr: strdup");
	}

	return paddr;
}

int
util_addr_ipv6(struct sockaddr_storage *ss)
{
	struct sockaddr_in *sin = (struct sockaddr_in *) ss;

	if (sin == NULL)
	{
		return 0;
	}

	if (ss->ss_family == AF_INET6) {
		return 1;
	}

	return 0;
}

int
util_addrtoint(struct sockaddr_storage *ss)
{
	struct sockaddr_in *sin;

	if (ss == NULL)
	{
		return -1;
	}

	sin = (struct sockaddr_in *) ss;

	/*
	 * FIXME: return -1 as address
	 */
	if (ss->ss_family != AF_INET) {
		return -1;
	}

	return ntohl(sin->sin_addr.s_addr);
}

void
util_addr_prefix(struct sockaddr_storage *ss, int prefix)
{
	int bits;
	uint32_t hostaddr;
	uint32_t mask;
	unsigned char *byte;
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;

	if (ss == NULL)
	{
		return;
	}

	sin = (struct sockaddr_in *) ss;
	sin6 = (struct sockaddr_in6 *) ss;

	if (ss->ss_family == AF_INET)
	{
		bits = 32 - prefix;
		if (bits <= 0)
		{
			return;
		}
		if (bits >= 32)
		{
			sin->sin_addr.s_addr = 0;
			return;
		}

		mask = ~((1U << bits) - 1U);
		hostaddr = ntohl(sin->sin_addr.s_addr);
		sin->sin_addr.s_addr = htonl(hostaddr & mask);

		return;
	}

	if (ss->ss_family == AF_INET6)
	{
		bits = 128 - prefix;
		if (bits <= 0)
		{
			return;
		}
		if (bits > 128)
		{
			bits = 128;
		}

		byte = sin6->sin6_addr.s6_addr + sizeof sin6->sin6_addr.s6_addr - 1;
		for (; bits > 0; --byte, bits -= 8)
		{
			*byte = bits >= 8 ? 0 : (unsigned char) (*byte & ~((1U << bits) - 1U));
		}
	}

	return;
}

int
util_file_exists(char *path)
{
	struct stat fs;

	if (path == NULL)
	{
		return -1;
	}

	if (stat(path, &fs) == 0) {
		return 1;
	}

	if(errno == ENOENT) {
		log_sys_notice("util_file_exists: stat \"%s\"", path);
		return 0;
	}

	log_warning("util_file_exists: stat");

	return -1;
}

int
util_file(char *path, char **buffer)
{
	struct stat fs;
	int fd;
	ssize_t n;
	size_t total, fsize;
	char *buf;

	if (path == NULL || buffer == NULL)
	{
		return -1;
	}

	*buffer = NULL;

	if ((fd = open(path, O_RDONLY)) == -1) {
		log_sys_warning("util_file: open '%s'", path);
		return -1;
	}

	if (fstat(fd, &fs) == -1) {
		log_sys_warning("util_file: fstat '%s'", path);
		close(fd);
		return -1;
	}

	if (fs.st_size < 0 || (uintmax_t) fs.st_size >= (uintmax_t) INT_MAX) {
		log_warning("util_file: '%s' invalid size", path);
		close(fd);
		return -1;
	}

	if (fs.st_size == 0) {
		log_notice("util_file: '%s' is empty", path);
		close(fd);
		return 0;
	}

	fsize = (size_t) fs.st_size;
	if ((buf = (char *) malloc(fsize + 1)) == NULL) {
		log_sys_warning("util_file: malloc");
		close(fd);
		return -1;
	}

	total = 0;
	while (total < fsize) {
		n = read(fd, buf + total, fsize - total);
		if (n == -1) {
			if (errno == EINTR) {
				continue;
			}
			log_sys_warning("util_file: read '%s'", path);
			free(buf);
			close(fd);
			return -1;
		}
		if (n == 0) {
			break;
		}
		total += (size_t) n;
	}

	close(fd);

	buf[total] = 0;
	*buffer = buf;

	return (int) total;
}

struct sockaddr_storage *
util_hostaddr(struct sockaddr_storage *ss)
{
	struct sockaddr_storage *cleancopy;
	struct sockaddr_in *sin, *sin_copy;
	struct sockaddr_in6 *sin6, *sin6_copy;

	if (ss == NULL)
	{
		log_debug("util_hostaddr: supplied sockaddr_storage is NULL");
		return NULL;
	}

	if (ss->ss_family != AF_INET && ss->ss_family != AF_INET6)
	{
		log_warning("util_hostaddr: unsupported address family %d",
			ss->ss_family);
		return NULL;
	}

	cleancopy = (struct sockaddr_storage *)
		calloc(1, sizeof(struct sockaddr_storage));

	if (cleancopy == NULL)
	{
		log_sys_warning("util_hostaddr: calloc");
		return NULL;
	}

	cleancopy->ss_family = ss->ss_family;

	if (ss->ss_family == AF_INET)
	{
		sin = (struct sockaddr_in *) ss;
		sin_copy = (struct sockaddr_in *) cleancopy;

		sin_copy->sin_addr = sin->sin_addr;

		return cleancopy;
	}

	sin6 = (struct sockaddr_in6 *) ss;
	sin6_copy = (struct sockaddr_in6 *) cleancopy;

	memcpy(&sin6_copy->sin6_addr, &sin6->sin6_addr,
		sizeof(sin6->sin6_addr));

	return cleancopy;
}

int
util_addrcmp(struct sockaddr_storage *ss1, struct sockaddr_storage *ss2)
{
	unsigned long inaddr1, inaddr2;
	int cmp;

	if (ss1 == NULL && ss2 == NULL)
	{
		return 0;
	}

	if (ss1 == NULL)
	{
		return -1;
	}

	if (ss2 == NULL)
	{
		return 1;
	}

	if (ss1->ss_family < ss2->ss_family) {
		return -1;
	}

	if (ss1->ss_family > ss2->ss_family) {
		return 1;
	}

	switch (ss1->ss_family) {

	case AF_INET:
		inaddr1 = ntohl(((struct sockaddr_in *) ss1)->sin_addr.s_addr);
		inaddr2 = ntohl(((struct sockaddr_in *) ss2)->sin_addr.s_addr);

		if (inaddr1 < inaddr2) {
			return -1;
		}

		if (inaddr1 > inaddr2) {
			return 1;
		}

		return 0;

	case AF_INET6:
		/*
		 * XXX: Simple implementation.
		 */
		cmp = memcmp(&((struct sockaddr_in6 *) ss1)->sin6_addr.s6_addr,
			      &((struct sockaddr_in6 *) ss2)->sin6_addr.s6_addr,
			      ADDR6_LEN);

		if (cmp < 0)
		{
			return -1;
		}
		if (cmp > 0)
		{
			return 1;
		}
		return 0;

	default:
		log_warning("util_addrcmp: bad address family");
	}

	return 0;
}


int
util_block_signals(int sig, ...)
{
	sigset_t	sigset;
	int		signal;
	va_list		ap;

	if (sigemptyset(&sigset))
	{
		log_sys_error("util_block_signals: sigemptyset");
		return -1;
	}

	if (sig == 0)
	{
		return 0;
	}

	if (sigaddset(&sigset, sig))
	{
		log_sys_error("util_block_signals: sigaddset");
		return -1;
	}

	va_start(ap, sig);

	while ((signal = va_arg(ap, int)))
	{
		if (sigaddset(&sigset, signal))
		{
			va_end(ap);
			log_sys_error("util_block_signals: sigaddset");
			return -1;
		}
	}

	va_end(ap);

	if (pthread_sigmask(SIG_BLOCK, &sigset, NULL))
	{
		log_sys_error("util_block_signals: pthread_sigmask");
		return -1;
	}

	return 0;
}

int
util_unblock_signals(int sig, ...)
{
	sigset_t	sigset;
	int		signal;
	va_list		ap;

	if (sigemptyset(&sigset))
	{
		log_sys_error("util_unblock_signals: sigemptyset");
		return -1;
	}

	if (sig == 0)
	{
		return 0;
	}

	if (sigaddset(&sigset, sig))
	{
		log_sys_error("util_unblock_signals: sigaddset");
		return -1;
	}

	va_start(ap, sig);

	while ((signal = va_arg(ap, int)))
	{
		if (sigaddset(&sigset, signal))
		{
			va_end(ap);
			log_sys_error("util_unblock_signals: sigaddset");
			return -1;
		}
	}

	va_end(ap);

	if (pthread_sigmask(SIG_UNBLOCK, &sigset, NULL))
	{
		log_sys_error("util_unblock_signals: pthread_sigmask");
		return -1;
	}

	return 0;
}

int
util_signal(int signum, void (*handler)(int))
{
	struct sigaction new, old;

	new.sa_handler = handler;
	sigemptyset(&new.sa_mask);
	new.sa_flags = 0;

	if(sigaction(signum, NULL, &old) == -1)
	{
		log_sys_error("util_signal: sigaction");
		return -1;
	}

	/*
	 * Check if a signal handler was already installed
	 */
	if (new.sa_handler != SIG_DFL &&
	    new.sa_handler != SIG_IGN &&
	    old.sa_handler != SIG_DFL &&
	    old.sa_handler != SIG_IGN)
	{
		log_error("util_signal: handler for signal %d already "
		    "installed", signum);
	}

	if(sigaction(signum, &new, NULL) == -1)
	{
		log_sys_error("util_signal: sigaction");
		return -1;
	}

	return 0;
}


static void *
util_thread_init(void *p)
{
	util_thread_t *ut = p;
	void *(*callback)(void *) = ut->ut_callback;
	void *arg = ut->ut_arg;

	free(ut);

	if (util_block_signals(SIGHUP, SIGTERM, SIGINT, 0))
	{
		log_die(EX_SOFTWARE,
		    "util_thread_init: util_block_signal failed");
	}

	return callback(arg);
}


int
util_thread_create(pthread_t *thread, void *callback, void *arg)
{
	pthread_attr_t attr;
	util_thread_t *ut;
	int r;

	ut = (util_thread_t *) malloc(sizeof (util_thread_t));
	if (ut == NULL)
	{
		log_sys_error("util_thread_create: malloc");
		return -1;
	}

	ut->ut_callback = callback;
	ut->ut_arg = arg;

	if ((r = pthread_attr_init(&attr)) != 0)
	{
		errno = r;
		log_sys_error("util_thread_create: pthread_attr_init");
		free(ut);
		return -1;
	}

	if ((r = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE)) != 0)
	{
		errno = r;
		log_sys_error("util_thread_create: pthread_attr_setdetachstate");
		pthread_attr_destroy(&attr);
		free(ut);
		return -1;
	}

	if ((r = pthread_create(thread, &attr, util_thread_init, ut)) != 0)
	{
		errno = r;
		log_sys_error("util_thread_create: pthread_create");
		pthread_attr_destroy(&attr);
		free(ut);
		return -1;
	}

	if ((r = pthread_attr_destroy(&attr)) != 0)
	{
		errno = r;
		log_sys_error("util_thread_create: pthread_attr_destroy");
		return -1;
	}

	return 0;
}


void
util_thread_join(pthread_t thread)
{
	static const char *edeadlk = "Deadlock";
	static const char *einval  = "Thread not joinable";
	static const char *esrch   = "No such thread";
	static const char *enknwn  = "Unknown error";

	const char *e = NULL;
	int r;

	r = pthread_join(thread, NULL);
	switch (r)
	{
	case 0:				break;
	case EDEADLK:	e = edeadlk;	break;
	case EINVAL:	e = einval;	break;
	case ESRCH:	e = esrch;	break;
	default:	e = enknwn;
	}

	if (e)
	{
		log_error("util_thread_join: pthread_join: %s", e);
	}

	return;
}


int
util_now(struct timespec *ts)
{
	if (clock_gettime(CLOCK_REALTIME, ts) == -1)
	{
		log_sys_error("util_now: clock_gettime");
		return -1;
	}

	return 0;
}


int
util_concat(char *buffer, int size, ...)
{
	va_list ap;
	char *part;
	size_t len, n;

	if (buffer == NULL || size <= 0)
	{
		return -1;
	}

	buffer[0] = 0;

	va_start(ap, size);

	for (len = 0;; len += n)
	{
		part = va_arg(ap, char *);
		if (part == NULL)
		{
			break;
		}

		n = strlen(part);

		if (n > (size_t) size - 1 - len)
		{
			va_end(ap);
			return -1;
		}

		memcpy(buffer + len, part, n + 1);
	}

	va_end(ap);

	return (int) len;
}


void
util_setgid(char *name)
{
	struct group *gr;

	/*
	 * util_setgid is not thread safe. It's used only once at startup by
	 * the initial program thread.
	 */
	gr = getgrnam(name);
	if (gr == NULL)
	{
		log_die(EX_SOFTWARE, "unknown group: %s", name);
	}

	if (geteuid() == 0 && setgroups(0, NULL) == -1)
	{
		log_sys_die(EX_OSERR, "util_setgid: setgroups");
	}

	if (setgid(gr->gr_gid))
	{
		log_sys_die(EX_OSERR, "util_setgid: setgid");
	}

	return;
}


void
util_setuid(char *name)
{
	struct passwd *pw;

	/*
	 * util_setuid is not thread safe. It's used only once at startup by
	 * the initial program thread.
	 */
	pw = getpwnam(name);
	if (pw == NULL)
	{
		log_die(EX_SOFTWARE, "unknown user: %s", name);
	}

	if (setuid(pw->pw_uid))
	{
		log_sys_die(EX_OSERR, "util_setuid: setuid");
	}

	return;
}


void
util_drop_privileges(char *user, char *group)
{
	struct passwd *pw = NULL;
	struct group *gr = NULL;
	gid_t gid = 0;
	int have_gid = 0;

	/*
	 * Not thread safe. Used only once at startup by the initial thread.
	 */
	if (user != NULL && *user != '\0')
	{
		pw = getpwnam(user);
		if (pw == NULL)
		{
			log_die(EX_SOFTWARE, "unknown user: %s", user);
		}
		gid = pw->pw_gid;
		have_gid = 1;
	}

	if (group != NULL && *group != '\0')
	{
		gr = getgrnam(group);
		if (gr == NULL)
		{
			log_die(EX_SOFTWARE, "unknown group: %s", group);
		}
		gid = gr->gr_gid;
		have_gid = 1;
	}

	if (geteuid() == 0)
	{
		if (pw != NULL)
		{
			if (initgroups(pw->pw_name, gid) == -1)
			{
				log_sys_die(EX_OSERR,
				    "util_drop_privileges: initgroups");
			}
		}
		else if (have_gid)
		{
			if (setgroups(0, NULL) == -1)
			{
				log_sys_die(EX_OSERR,
				    "util_drop_privileges: setgroups");
			}
		}
	}

	if (have_gid && setgid(gid) == -1)
	{
		log_sys_die(EX_OSERR, "util_drop_privileges: setgid");
	}

	if (pw != NULL && setuid(pw->pw_uid) == -1)
	{
		log_sys_die(EX_OSERR, "util_drop_privileges: setuid");
	}

	return;
}


void
util_daemonize(void)
{
	pid_t pid;
	int fd;

	/*
	 * Fork into background.
	 */
	pid = fork();
	if(pid == -1)
	{
		/*
		 * log is probably not initialized yet.
		 */
		perror("util_daemonize: fork");
		exit(EX_OSERR);
	}

	if(pid)
	{
		exit(EX_OK);
	}

	if(setsid() == -1)
	{
		perror("util_daemonize: setsid");
		exit(EX_OSERR);
	}

	if (chdir("/") == -1)
	{
		perror("util_daemonize: chdir");
		exit(EX_OSERR);
	}

	/*
	 * Redirect stdin, stdout, stderr to /dev/null
	 */
	fd = open("/dev/null", O_RDWR);
	if (fd == -1)
	{
		perror("util_daemonize: open");
		exit(EX_OSERR);
	}

	if (dup2(fd, STDIN_FILENO) == -1 ||
	    dup2(fd, STDOUT_FILENO) == -1 ||
	    dup2(fd, STDERR_FILENO) == -1)
	{
		if (fd > STDERR_FILENO)
		{
			close(fd);
		}
		exit(EX_OSERR);
	}

	if (fd > STDERR_FILENO)
	{
		close(fd);
	}

	return;
}


void
util_pidfile(char *path)
{
	pid_t pid;
	char string[32];
	int fd, len;
	int flags = O_WRONLY | O_CREAT | O_EXCL;

#ifdef O_NOFOLLOW
	flags |= O_NOFOLLOW;
#endif

	pid = getpid();

	len = snprintf(string, sizeof string, "%ld\n", (long) pid);
	if (len < 0 || (size_t) len >= sizeof string)
	{
		log_die(EX_SOFTWARE, "util_pidfile: snprintf failed");
	}

	fd = open(path, flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	if (fd == -1)
	{
		if (errno == EEXIST)
		{
			log_die(EX_SOFTWARE, "util_pidfile: %s exists", path);
		}
		log_sys_die(EX_SOFTWARE, "util_pidfile: open");
	}

	if (write(fd, string, (size_t) len) != len)
	{
		close(fd);
		unlink(path);
		log_sys_die(EX_SOFTWARE, "util_pidfile: write");
	}

	close(fd);

	return;
}


int
util_chmod(char *path, int mode_decimal)
{
	char user;
	char group;
	char others;
	mode_t mode = 0;

	user   = (mode_decimal / 100) & 7;
	group  = ((mode_decimal / 10) % 10) & 7;
	others = (mode_decimal % 10) & 7;

	/*
	 * FIXME: Is this translation neccessary?
	 */
	if (user   & 1<<2)	mode |= S_IRUSR;
	if (user   & 1<<1)	mode |= S_IWUSR;
	if (user   & 1<<0)	mode |= S_IXUSR;
	if (group  & 1<<2)	mode |= S_IRGRP;
	if (group  & 1<<1)	mode |= S_IWGRP;
	if (group  & 1<<0)	mode |= S_IXGRP;
	if (others & 1<<2)	mode |= S_IROTH;
	if (others & 1<<1)	mode |= S_IWOTH;
	if (others & 1<<0)	mode |= S_IXOTH;

	if (chmod(path, mode))
	{
		log_sys_error("util_chmod: chmod: %s", path);
		return -1;
	}

	return 0;
}

int
util_dirname(char *buffer, int size, char *path)
{
	struct stat s;
	char *p;
	size_t len;

	if (buffer == NULL || path == NULL || size <= 0)
	{
		return -1;
	}

	len = strlen(path);
	if ((size_t) size < len + 1)
	{
		log_error("util_dirname: buffer exhausted");
		return -1;
	}

	memcpy(buffer, path, len + 1);

	if (stat(path, &s))
	{
		log_sys_error("util_dirname: stat");
		return -1;
	}

	/*
	 * Path already is a directory
	 */
	if (S_ISDIR(s.st_mode))
	{
		while (len > 1 && buffer[len - 1] == '/')
		{
			buffer[--len] = 0;
		}

		return 0;
	}

	/*
	 * Missing slash
	 */
	p = strrchr(buffer, '/');
	if (p == NULL)
	{
		return -1;
	}

	if (p == buffer)
	{
		buffer[1] = 0;
	}
	else
	{
		*p = 0;
	}

	return 0;
}

int
util_stripped_filename(char *buffer, int size, char *path)
{
	const char *filename;
	char *ending;
	size_t flen;

	if (buffer == NULL || path == NULL || size <= 0)
	{
		return -1;
	}

	filename = strrchr(path, '/');
	if (filename == NULL)
	{
		filename = path;
	}
	else
	{
		// Skip slash
		filename++;

		// Trailing slash
		if (filename[0] == '\0')
		{
			buffer[0] = 0;
			return 0;
		}
	}

	flen = strlen(filename);
	if ((size_t) size <= flen)
	{
		log_error("util_stripped_filename: buffer exhausted");
		return -1;
	}

	memcpy(buffer, filename, flen + 1);

	ending = strchr(buffer, '.');
	if (ending != NULL)
	{
		*ending = 0;
	}

	return 0;
}

void
util_tolower(char *p)
{
	if (p == NULL)
	{
		return;
	}

	for (; *p; ++p)
	{
		unsigned char c = (unsigned char) *p;
		if (isupper(c))
		{
			*p = (char) tolower(c);
		}
	}

	return;
}


#ifdef DEBUG

void
util_test(int n)
{
	char *p;
	char buffer[BUFLEN];
	struct sockaddr_storage *ss, *addr1, *addr2;
	struct timespec ts;
	unsigned long ul;
	int i;

	/*
	 * util_strdupenc
	 */
	TEST_ASSERT((p = util_strdupenc("<test>", "<>")) != NULL);
	TEST_ASSERT(strcmp(p, "test") == 0);
	free(p);

	TEST_ASSERT((p = util_strdupenc("-test-", "--")) != NULL);
	TEST_ASSERT(strcmp(p, "test") == 0);
	free(p);

	TEST_ASSERT((p = util_strdupenc("test", "<>")) != NULL);
	TEST_ASSERT(strcmp(p, "test") == 0);
	free(p);

	TEST_ASSERT((p = util_strdupenc("", "\"\"")) != NULL);
	TEST_ASSERT(strcmp(p, "") == 0);
	free(p);

	TEST_ASSERT((p = util_strdupenc("\"\"", "\"\"")) != NULL);
	TEST_ASSERT(strcmp(p, "") == 0);
	free(p);

	TEST_ASSERT((p = util_strdupenc("\"", "\"\"")) != NULL);
	TEST_ASSERT(strcmp(p, "\"") == 0);
	free(p);

	/*
	 * util_quote
	 */
	TEST_ASSERT(util_quote(buffer, sizeof buffer, "hello", "\"") == 0);
	TEST_ASSERT(strcmp(buffer, "\"hello\"") == 0);
	TEST_ASSERT(util_quote(buffer, sizeof buffer, "hello", "<>") == 0);
	TEST_ASSERT(strcmp(buffer, "<hello>") == 0);
	TEST_ASSERT(util_quote(buffer, sizeof buffer, "a\"b", "\"") == -1);
	TEST_ASSERT(util_quote(buffer, sizeof buffer, "hello", "") == -1);
	TEST_ASSERT(util_quote(buffer, 3, "hello", "\"") == -1);
	TEST_ASSERT(util_quote(NULL, sizeof buffer, "hello", "\"") == -1);

	/*
	 * util_strmail & util_strdomain
	 */
	TEST_ASSERT(util_strmail(buffer, sizeof buffer, "Test <test@test.com>") > 0);
	TEST_ASSERT(strcmp(buffer, "test@test.com") == 0);

	// Must fail
	TEST_ASSERT(util_strmail(buffer, sizeof buffer, "Test >test@test.com<") == -1);
	TEST_ASSERT(util_strmail(buffer, sizeof buffer, NULL) == -1);

	TEST_ASSERT(util_strdomain(buffer, sizeof buffer, "user@example.com") == 11);
	TEST_ASSERT(strcmp(buffer, "example.com") == 0);
	// Exact buffer size fit (11 + 1 = 12) and off-by-one overflow (11)
	TEST_ASSERT(util_strdomain(buffer, 12, "user@example.com") == 11);
	TEST_ASSERT(strcmp(buffer, "example.com") == 0);
	TEST_ASSERT(util_strdomain(buffer, 11, "user@example.com") == -1);
	TEST_ASSERT(util_strdomain(buffer, sizeof buffer, "no-at-sign") == 0);
	TEST_ASSERT(buffer[0] == '\0');
	TEST_ASSERT(util_strdomain(buffer, sizeof buffer, NULL) == -1);

	/*
         * util_strtoaddr, util_addrtostr, util_addr_prefix, util_hostaddr
	 */
	TEST_ASSERT((ss = util_strtoaddr("127.0.0.1")) != NULL);
	TEST_ASSERT((p = util_addrtostr(ss)) != NULL);
	TEST_ASSERT(strcmp(p, "127.0.0.1") == 0);
	free(p);
	{
		struct sockaddr_storage *ha = util_hostaddr(ss);
		TEST_ASSERT(ha != NULL);
		TEST_ASSERT(util_addrcmp(ha, ss) == 0);
		free(ha);
	}
	free(ss);

	TEST_ASSERT((ss = util_strtoaddr("1234::5678")) != NULL);
	TEST_ASSERT((p = util_addrtostr(ss)) != NULL);
	TEST_ASSERT(strcmp(p, "1234::5678") == 0);
	free(p);
	{
		struct sockaddr_storage *ha = util_hostaddr(ss);
		TEST_ASSERT(ha != NULL);
		TEST_ASSERT(util_addrcmp(ha, ss) == 0);
		free(ha);
	}
	free(ss);

	// Non-IP address family must fail cleanly
	{
		struct sockaddr_storage nonip;
		memset(&nonip, 0, sizeof nonip);
		nonip.ss_family = AF_UNIX;
		TEST_ASSERT(util_hostaddr(&nonip) == NULL);
	}

	// util_addr_prefix IPv4 (/24, /0, /32) and IPv6 (/56, /64, /0, /128)
	TEST_ASSERT((ss = util_strtoaddr("192.168.12.34")) != NULL);
	util_addr_prefix(ss, 24);
	TEST_ASSERT((p = util_addrtostr(ss)) != NULL);
	TEST_ASSERT(strcmp(p, "192.168.12.0") == 0);
	free(p);
	util_addr_prefix(ss, 0);
	TEST_ASSERT((p = util_addrtostr(ss)) != NULL);
	TEST_ASSERT(strcmp(p, "0.0.0.0") == 0);
	free(p);
	free(ss);

	TEST_ASSERT((ss = util_strtoaddr("2001:db8:abcd:ef12::1234")) != NULL);
	util_addr_prefix(ss, 56);
	TEST_ASSERT((p = util_addrtostr(ss)) != NULL);
	TEST_ASSERT(strcmp(p, "2001:db8:abcd:ef00::") == 0);
	free(p);
	util_addr_prefix(ss, 0);
	TEST_ASSERT((p = util_addrtostr(ss)) != NULL);
	TEST_ASSERT(strcmp(p, "::") == 0);
	free(p);
	free(ss);
	util_addr_prefix(NULL, 24);

	TEST_ASSERT(util_strtoaddr(NULL) == NULL);

	/*
	 * util_addrtoint
	 */
	TEST_ASSERT((ss = util_strtoaddr("1.1.1.1")) != NULL);
	TEST_ASSERT((ul = util_addrtoint(ss)) == 0x01010101);
	free(ss);

	// Must fail
	TEST_ASSERT(util_addrtoint(NULL) == -1);

	/*
	 * util_file_exists
	 */
	TEST_ASSERT(util_file_exists("/") == 1);
	TEST_ASSERT(util_file_exists("/nonexistent") == 0);

	// Must fail
	TEST_ASSERT(util_file_exists(NULL) == -1);

	/*
 	 * util_file
 	 */
	{
		char tmpfile[128];
		FILE *fp;
		const char *payload = "mopher util_file test payload\nline2\n";

		snprintf(tmpfile, sizeof tmpfile, "/tmp/mopher_util_test_%ld_%d.tmp",
		    (long) getpid(), n);
		fp = fopen(tmpfile, "wb");
		TEST_ASSERT(fp != NULL);
		TEST_ASSERT(fwrite(payload, 1, strlen(payload), fp) == strlen(payload));
		fclose(fp);

		TEST_ASSERT((i = util_file(tmpfile, &p)) == (int) strlen(payload));
		TEST_ASSERT(strlen(p) == (size_t) i);
		TEST_ASSERT(strcmp(p, payload) == 0);
		free(p);
		unlink(tmpfile);
	}

	TEST_ASSERT((i = util_file("/etc/hosts", &p)) > 0);
	// Strlen should match file size
	TEST_ASSERT(strlen(p) == (size_t) i);
	free(p);

	// Must fail
	TEST_ASSERT(util_file("/nonexistent", &p) == -1);

	/*
	 * util_pidfile
	 */
	{
		char pidpath[128];
		char *pidbuf = NULL;
		int pidlen;

		snprintf(pidpath, sizeof pidpath, "/tmp/mopher_pid_test_%ld_%d.pid",
		    (long) getpid(), n);
		unlink(pidpath);
		util_pidfile(pidpath);
		pidlen = util_file(pidpath, &pidbuf);
		TEST_ASSERT(pidlen > 0 && pidbuf != NULL);
		TEST_ASSERT(atol(pidbuf) == (long) getpid());
		free(pidbuf);
		unlink(pidpath);
	}

	/*
	 * util_block_signals / util_unblock_signals (first signal must be blocked!)
	 */
	{
		sigset_t cur;
		TEST_ASSERT(util_block_signals(SIGUSR2, 0) == 0);
		TEST_ASSERT(sigprocmask(SIG_SETMASK, NULL, &cur) == 0);
		TEST_ASSERT(sigismember(&cur, SIGUSR2) == 1);
		TEST_ASSERT(util_unblock_signals(SIGUSR2, 0) == 0);
		TEST_ASSERT(sigprocmask(SIG_SETMASK, NULL, &cur) == 0);
		TEST_ASSERT(sigismember(&cur, SIGUSR2) == 0);
	}

	/*
	 * util_addrcmp
	 */
	TEST_ASSERT((addr1 = util_strtoaddr("192.168.1.1")) != NULL);
	TEST_ASSERT((addr2 = util_strtoaddr("192.168.1.1")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == 0);
	free(addr2);

	// Address is greater
	TEST_ASSERT((addr2 = util_strtoaddr("192.168.1.2")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == -1);
	free(addr2);

	// Address is smaller
	TEST_ASSERT((addr2 = util_strtoaddr("192.168.1.0")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == 1);
	free(addr2);

	// IPv6 is greater than IPv4
	TEST_ASSERT((addr2 = util_strtoaddr("::2")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == -1);
	free(addr1);

	TEST_ASSERT((addr1 = util_strtoaddr("::2")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == 0);
	free(addr2);

	// Address is greater
	TEST_ASSERT((addr2 = util_strtoaddr("::3")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == -1);
	free(addr2);

	// Address is smaller
	TEST_ASSERT((addr2 = util_strtoaddr("::1")) != NULL);
	TEST_ASSERT(util_addrcmp(addr1, addr2) == 1);
	free(addr2);
	free(addr1);

	/*
	 * util_now
	 */
	TEST_ASSERT(util_now(&ts) == 0);

	/*
	 * util_concat
	 */
	TEST_ASSERT(util_concat(buffer, sizeof buffer, "foo", "bar", "99", NULL) == 8);
	TEST_ASSERT(strcmp(buffer, "foobar99") == 0);
	TEST_ASSERT(util_concat(buffer, sizeof buffer, NULL) == 0);
	TEST_ASSERT(buffer[0] == '\0');
	TEST_ASSERT(util_concat(buffer, 5, "foo", "bar", NULL) == -1);

	/*
	 * util_dirname
	 */
	TEST_ASSERT(util_dirname(buffer, sizeof buffer, "/etc/hosts") == 0);
	TEST_ASSERT(strcmp(buffer, "/etc") == 0);

	TEST_ASSERT(util_dirname(buffer, sizeof buffer, "/nonexistent_file") == -1);

	TEST_ASSERT(util_dirname(buffer, sizeof buffer, "/tmp") == 0);
	TEST_ASSERT(strcmp(buffer, "/tmp") == 0);

	TEST_ASSERT(util_dirname(buffer, sizeof buffer, "/tmp/") == 0);
	TEST_ASSERT(strcmp(buffer, "/tmp") == 0);

	TEST_ASSERT(util_dirname(buffer, sizeof buffer, "/") == 0);
	TEST_ASSERT(strcmp(buffer, "/") == 0);

	/*
	 * util_stripped_filename
	 */
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "foobar") == 0);
	TEST_ASSERT(strcmp(buffer, "foobar") == 0);
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "foobar.txt") == 0);
	TEST_ASSERT(strcmp(buffer, "foobar") == 0);
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "/foobar.txt") == 0);
	TEST_ASSERT(strcmp(buffer, "foobar") == 0);
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "/tmp/foobar.txt") == 0);
	TEST_ASSERT(strcmp(buffer, "foobar") == 0);
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "/usr/local/lib/foobar.txt.0") == 0);
	TEST_ASSERT(strcmp(buffer, "foobar") == 0);
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "/") == 0);
	TEST_ASSERT(strlen(buffer) == 0);
	TEST_ASSERT(util_stripped_filename(buffer, sizeof buffer, "/foldername/") == 0);
	TEST_ASSERT(strlen(buffer) == 0);

	/*
         * util_tolower (including non-ASCII high-bit bytes)
         */
	snprintf(buffer, sizeof buffer, "FOOBAR\xc3\x80");
	util_tolower(buffer);
	TEST_ASSERT(strcmp(buffer, "foobar\xc3\x80") == 0);
	
	return;
}

#endif
