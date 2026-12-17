#include <config.h>

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sysexits.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netdb.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>

#include <log.h>

static int
sock_unix_listen(char *path, int backlog)
{
	int fd = -1;
	struct sockaddr_un sa;
	size_t plen;

	if (path == NULL) {
		return -1;
	}

	plen = strlen(path);
	if (plen == 0 || plen >= sizeof(sa.sun_path)) {
		log_error("sock_unix_listen: invalid socket path length");
		return -1;
	}

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_LOCAL;
	memcpy(sa.sun_path, path, plen + 1);

	fd = socket(AF_LOCAL, SOCK_STREAM, 0);
	if(fd == -1) {
		log_sys_error("sock_unix_listen: socket");
		goto error;
	}

	if(bind(fd, (struct sockaddr*) &sa, sizeof sa) == -1) {
		log_sys_error("sock_unix_listen: bind: %s", path);
		goto error;
	}

	/*
	 * Apply restrictive permissions before listen() so no peer can
	 * connect while the socket still has default umask permissions.
	 */
	if (util_chmod(path, cf_control_socket_permissions))
	{
		unlink(path);
		close(fd);
		log_die(EX_SOFTWARE, "sock_unix_listen: util_chmod failed");
	}

	if(listen(fd, backlog) == -1) {
		log_sys_error("sock_unix_listen: listen: %s", path);
		unlink(path);
		goto error;
	}

	return fd;


error:

	if (fd >= 0) {
		close(fd);
	}

	return -1;

}


void
sock_unix_unlink(char *uri)
{
	if (uri == NULL || strncmp(uri, "unix:", 5) != 0) {
		log_error("sock_unix_unlink: bad socket name \"%s\"",
			uri ? uri : "(null)");
		return;
	}

	if(unlink(uri + 5)) {
		log_sys_error("sock_unix_unlink: unlink %s", uri + 5);
	}

	log_debug("sock_unix_unlink: %s removed", uri + 5);

	return;
}

static int64_t
sock_monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
		return (int64_t) time(NULL) * 1000;
	}

	return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int
sock_connect_timeout(int fd, struct sockaddr *sa, socklen_t len, int timeout)
{
	int arg, opt;
	socklen_t optlen = sizeof opt;
	struct pollfd pfd;
	int success = -1;
	int64_t deadline_ms;

	if (timeout < 0)
	{
		timeout = 0;
	}
	deadline_ms = sock_monotonic_ms() + (int64_t) timeout * 1000;

	// Get Flags
	arg = fcntl(fd, F_GETFL);
	if (arg == -1)
	{
		log_sys_error("sock_connect_timeout: fcntl");
		return -1;
	}

	// Add O_NONBLOCK
	if (fcntl(fd, F_SETFL, arg | O_NONBLOCK) == -1)
	{
		log_sys_error("sock_connect_timeout: fcntl");
		return -1;
	}

	success = connect(fd, sa, len);
	if (success == -1)
	{
		if (errno != EINPROGRESS)
		{
			log_sys_error("sock_connect_timeout: connect");
			return -1;
		}
	}

	while (success == -1)
	{
		int64_t rem_ms = deadline_ms - sock_monotonic_ms();
		int poll_ms = (rem_ms <= 0) ? 0 : (rem_ms > INT_MAX ? INT_MAX : (int) rem_ms);

		pfd.fd = fd;
		pfd.events = POLLOUT;
		pfd.revents = 0;

		switch(poll(&pfd, 1, poll_ms))
		{
		case -1:
			if (errno == EINTR)
			{
				continue;
			}

			log_sys_error("sock_connect_timeout: poll");
			return -1;

		// Time exceeded
		case 0:
			log_error("sock_connect_timeout: time exceeded");
			return -1;

		default:
			success = 0;
			break;
		}
	}

	// Socket connected
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (void *) &opt, &optlen) == -1)
	{
		log_sys_error("sock_connect_timeout: getsockopt");
		return -1;
	}
	if (opt)
	{
		log_notice("sock_connect_timeout: connection failed");
		return -1;
	}

	// Get Flags
	arg = fcntl(fd, F_GETFL);
	if (arg == -1)
	{
		log_sys_error("sock_connect_timeout: fcntl");
		return -1;
	}

	// Remove O_NONBLOCK
	if (fcntl(fd, F_SETFL, arg & (~O_NONBLOCK)) == -1)
	{
		log_sys_error("sock_connect_timeout: fcntl");
		return -1;
	}

	return 0;
}


static int
sock_unix_connect(char *path, int timeout)
{
	int fd;
	struct sockaddr_un sa;
	size_t plen;

	if (path == NULL) {
		return -1;
	}

	plen = strlen(path);
	if (plen == 0 || plen >= sizeof(sa.sun_path)) {
		log_error("sock_unix_connect: invalid socket path length");
		return -1;
	}

	fd = socket(AF_LOCAL, SOCK_STREAM, 0);
	if (fd == -1) {
		log_sys_error("sock_unix_connect: socket: \"%s\"", path);
		return -1;
	}

	memset(&sa, 0, sizeof sa);

	sa.sun_family = AF_LOCAL;
	memcpy(sa.sun_path, path, plen + 1);

	if(sock_connect_timeout(fd, (struct sockaddr *) &sa, sizeof sa, timeout))
	{
		log_error("sock_connect_unix: %s: connection failed",
			path);
		close(fd);
		return -1;
	}

	return fd;
}

static int
sock_inet_listen(char *bindaddr, char *port, int backlog)
{
	struct addrinfo hints;
	struct addrinfo *res;
	struct addrinfo *next;
	int e;
	int fd = -1;
	int opt = 1;

	memset(&hints, 0, sizeof(hints));

	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_PASSIVE;

	e = getaddrinfo(bindaddr, port, &hints, &res);
	if (e) {
		log_error("sock_inet_listen: getaddrinfo: %s",
			gai_strerror(e));
		return -1;
	}

	for(next = res; next != NULL; next = next->ai_next) {
		fd = socket(next->ai_family, next->ai_socktype,
			next->ai_protocol);

		if(fd == -1) {
			continue;
		}

		if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt))
		{
			log_sys_error("sock_inet_listen: setsockopt");
		}

		if(bind(fd, next->ai_addr, next->ai_addrlen) == 0) {
			break;
		}

		close(fd);
		fd = -1;
	}

	freeaddrinfo(res);

	if (fd == -1) {
		log_die(EX_OSERR, "sock_inet_listen: can't bind to %s:%s",
			bindaddr ? bindaddr : "*", port);
	}

	if(listen(fd, backlog) == -1) {
		close(fd);
		log_sys_die(EX_OSERR, "sock_inet_listen: listen \"%s\"", port);
	}

	return fd;
}


static int
sock_inet_connect(char *host, char *port, int timeout)
{
	struct addrinfo *res, *ai;
	struct addrinfo hints;
	int e;
	int fd = -1;


	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;

	if((e = getaddrinfo(host, port, &hints, &ai))) {
		log_error("sock_inet_connect: getaddrinfo %s:%s: %s",
			host, port, gai_strerror(e));
		return -1;
	}

	for(res = ai;res != NULL; res = res->ai_next) {
		fd = socket(res->ai_family, res->ai_socktype,
			res->ai_protocol);

		if(fd == -1) {
			continue;
		}

		if(sock_connect_timeout(fd, res->ai_addr, res->ai_addrlen, timeout) == 0) {
			break;
		}

		close(fd);
		fd = -1;
	}

	freeaddrinfo(ai);
	if (fd == -1) {
		log_error("sock_inet_connect: %s@%s: connection failed", port,
			host);
		return -1;
	}

	return fd;
}


int
sock_listen(char *uri, int backlog)
{
	char *bindaddr;
	char *port;
	int r;

	if (uri == NULL) {
		return -1;
	}

	if(strncmp(uri, "unix:", 5) == 0) {
		return sock_unix_listen(uri + 5, backlog);
	}

	if(strncmp(uri, "inet:", 5) == 0) {
		if ((port = strdup(uri + 5)) == NULL) {
			log_sys_error("sock_listen: strdup");
			return -1;
		}
		if((bindaddr = strrchr(port, '@'))) {
			*bindaddr++ = 0;
		}
		else {
			bindaddr = NULL;
		}

		r = sock_inet_listen(bindaddr, port, backlog);
		free(port);
		return r;
	}

	log_error("sock_listen: bad socket string \"%s\"", uri);

	return -1;
}


int
sock_connect(char *uri)
{
	char *host;
	char *port;
	int r;

	if (uri == NULL) {
		return -1;
	}

	/*
	 * UNIX domain sockets
	 */
	if(strncmp(uri, "unix:", 5) == 0) {
		return sock_unix_connect(uri + 5, cf_connect_timeout);
	}

	if(strncmp(uri, "inet:", 5) != 0) {
		log_error("sock_connect: bad socket uri '%s'", uri);
		return -1;
	}

	/*
	 * TCP sockets
	 */
	if((port = strdup(uri + 5)) == NULL) {
		log_sys_error("sock_connect: strdup");
		return -1;
	}

	if((host = strrchr(port, '@')) == NULL) {
		log_error("sock_connect: bad socket string \"%s\"", port);
		free(port);
		return -1;
	}
	*host++ = 0;

	r = sock_inet_connect(host, port, cf_connect_timeout);

	free(port);

	return r;
}

int
sock_connect_config(char *confkey)
{
	char *uri;

	uri = cf_get_value(VT_STRING, confkey, NULL);
	if (uri == NULL)
	{
		log_error("sock_connect_config: unknown config key %s", confkey);
		return -1;
	}

	return sock_connect(uri);
}

int
sock_rr_init_var(sock_rr_t *sr, var_t *v)
{
	ll_entry_t *pos;
	var_t *item;

	if (sr == NULL || v == NULL)
	{
		return -1;
	}

	memset(sr, 0, sizeof (sock_rr_t));
	ll_init(&sr->sr_list);

	if (pthread_mutex_init(&sr->sr_mutex, NULL))
	{
		log_error("sock_rr_init_var: pthread_mutex_init failed");
		return -1;
	}

	if (v->v_type == VT_STRING && v->v_data != NULL)
	{
		if (LL_INSERT(&sr->sr_list, v->v_data) == -1)
		{
			pthread_mutex_destroy(&sr->sr_mutex);
			ll_clear(&sr->sr_list, NULL);
			return -1;
		}
	}
	else if (v->v_type == VT_LIST && v->v_data != NULL)
	{
		pos = LL_START((ll_t *) v->v_data);
		while ((item = ll_next((ll_t *) v->v_data, &pos)))
		{
			if (item->v_type != VT_STRING || item->v_data == NULL ||
			    LL_INSERT(&sr->sr_list, item->v_data) == -1)
			{
				pthread_mutex_destroy(&sr->sr_mutex);
				ll_clear(&sr->sr_list, NULL);
				return -1;
			}
		}
	}
	else
	{
		pthread_mutex_destroy(&sr->sr_mutex);
		return -1;
	}

	if (sr->sr_list.ll_size == 0)
	{
		pthread_mutex_destroy(&sr->sr_mutex);
		return -1;
	}

	sr->sr_pos = LL_START(&sr->sr_list);
	return 0;
}

int
sock_rr_init(sock_rr_t *sr, char *confkey)
{
	memset(sr, 0, sizeof (sock_rr_t));
	ll_init(&sr->sr_list);

	if (pthread_mutex_init(&sr->sr_mutex, NULL))
	{
		log_error("sock_rr_init: pthread_mutex_init failed");
		return -1;
	}

	if (cf_load_list(&sr->sr_list, confkey, VT_STRING))
	{
		pthread_mutex_destroy(&sr->sr_mutex);
		log_error("sock_rr_init: cf_load_list for %s failed", confkey);
		return -1;
	}

	sr->sr_pos = LL_START(&sr->sr_list);

	return 0;
}

void
sock_rr_clear(sock_rr_t *sr)
{
	if (pthread_mutex_destroy(&sr->sr_mutex))
	{
		log_error("sock_rr_clear: pthread_mutex_destroy failed");
	}

	ll_clear(&sr->sr_list, NULL);

	return;
}

int
sock_connect_rr(sock_rr_t *sr)
{
	int i;
	int attempts;
	int fd = -1;
	char *uri;

	if (sr == NULL || sr->sr_list.ll_size == 0)
	{
		return -1;
	}

	attempts = cf_connect_retries;
	if (attempts < sr->sr_list.ll_size)
	{
		attempts = sr->sr_list.ll_size;
	}
	if (attempts < 1)
	{
		attempts = 1;
	}

	for (i = 0; i < attempts; ++i)
	{
		if (pthread_mutex_lock(&sr->sr_mutex))
		{
			log_sys_error("sock_connect_rr: pthread_mutex_lock");
			return -1;
		}

		uri = ll_next(&sr->sr_list, &sr->sr_pos);
		if (uri == NULL)
		{
			sr->sr_pos = LL_START(&sr->sr_list);
			uri = ll_next(&sr->sr_list, &sr->sr_pos);
		}

		if (pthread_mutex_unlock(&sr->sr_mutex))
		{
			log_sys_error("sock_connect_rr: pthread_mutex_unlock");
		}

		if (uri == NULL)
		{
			break;
		}

		fd = sock_connect(uri);
		if (fd >= 0)
		{
			break;
		}

		log_notice("sock_connect_rr: %s: connection failed", uri);
	}

	return fd;
}

#ifdef DEBUG

void
sock_test(int n)
{
	char uri[128];
	char long_uri[256];
	int srv, cli, acc;
	char msg[16] = "ping";
	char buf[16];
	ssize_t r;

	// Oversized unix sun_path must be rejected cleanly
	memset(long_uri, 'a', sizeof long_uri - 1);
	memcpy(long_uri, "unix:/tmp/", 10);
	long_uri[sizeof long_uri - 1] = '\0';
	TEST_ASSERT(sock_listen(long_uri, 5) == -1);
	TEST_ASSERT(sock_connect(long_uri) == -1);

	// Invalid URIs must fail cleanly
	TEST_ASSERT(sock_listen("baduri", 5) == -1);
	TEST_ASSERT(sock_connect("baduri") == -1);
	sock_unix_unlink("unix:");
	sock_unix_unlink("inet:1234@127.0.0.1");
	sock_unix_unlink(NULL);

	// Unix socket listen -> connect -> accept -> echo round-trip
	snprintf(uri, sizeof uri, "unix:/tmp/mopher_sock_%ld_%d.sock",
		(long) getpid(), n);
	sock_unix_unlink(uri);

	srv = sock_listen(uri, 8);
	TEST_ASSERT(srv >= 0);

	cli = sock_connect(uri);
	TEST_ASSERT(cli >= 0);

	acc = accept(srv, NULL, NULL);
	TEST_ASSERT(acc >= 0);

	r = write(cli, msg, 4);
	TEST_ASSERT(r == 4);
	memset(buf, 0, sizeof buf);
	r = read(acc, buf, 4);
	TEST_ASSERT(r == 4 && memcmp(buf, "ping", 4) == 0);

	close(acc);
	close(cli);
	close(srv);
	sock_unix_unlink(uri);

	// IPv4 loopback ephemeral listen socket
	srv = sock_listen("inet:0@127.0.0.1", 8);
	TEST_ASSERT(srv >= 0);
	close(srv);
}

#endif
