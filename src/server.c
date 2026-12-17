#include <config.h>

#include <stdio.h>
#include <unistd.h>
#include <pthread.h>
#include <stdlib.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <string.h>

#ifdef WITH_OPENSSL
#include <openssl/crypto.h>
#endif

#include <mopher.h>

#define MAX_CLIENTS 10
#define BACKLOG 16
#define RECV_BUFFER 4096
#define MAXARGS 16
#define FUNC_BUCKETS 64
#define MAX_BUFFER 10000000

static server_function_t server_functions[] = {
	{ "table_dump",	        "Dump table",		        server_table_dump },
	{ "greylist_dump",	"Dump greylist tuples",		server_greylist_dump },
	{ "greylist_pass",	"Let tuple pass greylistung",	server_greylist_pass },
	{ "reload",		"Reload TLS certificates and signing keys", server_reload },
	{ "help",		"Print this message",		server_help },
	{ "quit",		"close connection",		server_quit },
#ifdef DEBUG
	{ "dummy",		"function dummy",		server_dummy },
#endif
	{ NULL,			NULL,				NULL },
};

static sht_t server_function_table;
static int server_socket = -1;
static int server_clients[MAX_CLIENTS];
static int server_running;
static pthread_mutex_t server_mutex = PTHREAD_MUTEX_INITIALIZER;
static int server_started;
static pthread_t server_thread;

static int
server_is_running(void)
{
	int running;

	pthread_mutex_lock(&server_mutex);
	running = server_running;
	pthread_mutex_unlock(&server_mutex);

	return running;
}

static char server_table_empty[] = "table is empty\n";


static void
server_usr2(int sig)
{
	(void) sig;
}

static ssize_t
server_write_all(int sock, const void *buf, size_t len)
{
	const unsigned char *p = (const unsigned char *) buf;
	size_t sent = 0;

	while (sent < len)
	{
		ssize_t n = send(sock, p + sent, len - sent,
#ifdef MSG_NOSIGNAL
			MSG_NOSIGNAL
#else
			0
#endif
		);
		if (n == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			return -1;
		}
		if (n == 0)
		{
			return -1;
		}
		sent += (size_t) n;
	}

	return (ssize_t) sent;
}


int server_ok(int sock)
{
	if (server_write_all(sock, "OK", 2) == -1)
	{
		log_sys_error("server_ok: write");
		return -1;
	}

	return 0;
}


int server_check(int sock)
{
	char ok[2];
	size_t got = 0;

	while (got < sizeof ok)
	{
		ssize_t n = read(sock, ok + got, sizeof ok - got);
		if (n == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			log_sys_error("server_check: read");
			return -1;
		}
		if (n == 0)
		{
			log_error("server_check: unexpected EOF");
			return -1;
		}
		got += (size_t) n;
	}

	if (memcmp(ok, "OK", 2))
	{
		// Hex debug, could be binary data
		log_error("server_check: expected 0x%02x%02x ('OK') got 0x%02x%02x",
			(unsigned char) 'O', (unsigned char) 'K',
			(unsigned char) ok[0], (unsigned char) ok[1]);
		return 1;
	}

	return 0;
}


int
server_reply(int sock, const char *message, ...)
{
	int len;
	ssize_t n;
	char buffer[RECV_BUFFER];
	va_list ap;

	va_start(ap, message);
	len = vsnprintf(buffer, sizeof buffer, message, ap);
	va_end(ap);

	if (len < 0 || (size_t) len >= sizeof buffer - 1) // Need to add \n here
	{
		log_error("server_reply: buffer exhausted");
		return -1;
	}

	// No need for \0 here.
	buffer[len] = '\n';

	n = server_write_all(sock, buffer, (size_t) len + 1);
	if (n == -1)
	{
		log_sys_error("server_reply: write");
		return -1;
	}

	return (int) n;
}

static int
server_output(int sock, char *buffer, int size)
{
	ssize_t n;

	if (server_reply(sock, "%d", size) == -1)
	{
		log_error("server_output: server_reply failed");
		return -1;
	}

	if (server_check(sock))
	{
		log_error("server_output: server_check failed");
		return -1;
	}

	n = server_write_all(sock, buffer, (size_t) size);
	if (n == -1)
	{
		log_sys_error("server_output: write");
		return -1;
	}

	return (int) n;
}


int
server_cmd(int sock, char *cmd)
{
	log_debug("server_cmd: command '%s'", cmd);
	if (server_reply(sock, "%s", cmd) == -1)
	{
		log_error("server_cmd: server_reply failed");
		return -1;
	}

	if (server_check(sock))
	{
		log_error("server_cmd: server_check failed");
		return -1;
	}

	return 0;
}

int
server_data_cmd(int sock, char *cmd, char **buffer)
{
	char recv[RECV_BUFFER];
	ssize_t n;
	int size, completed;
	char *endptr = NULL;
	long parsed;

	*buffer = NULL;

	log_debug("server_data_cmd: command '%s'", cmd);
	if (server_reply(sock, "%s", cmd) == -1)
	{
		log_error("server_data_cmd: server_reply failed");
		return -1;
	}

	n = read(sock, recv, sizeof recv - 1);
	if (n <= 0)
	{
		if (n == -1)
		{
			log_sys_error("server_data_cmd: read");
		}
		else
		{
			log_error("server_data_cmd: unexpected EOF");
		}
		return -1;
	}
	recv[n] = '\0';

	errno = 0;
	parsed = strtol(recv, &endptr, 10);
	if (errno != 0 || endptr == recv || parsed < 0 || parsed > MAX_BUFFER)
	{
		log_error("server_data_cmd: bad buffer size");
		return -1;
	}
	size = (int) parsed;

	*buffer = (char *) malloc((size_t) size + 1);
	if (*buffer == NULL)
	{
		log_sys_error("server_data_cmd: malloc");
		return -1;
	}

	if (server_ok(sock))
	{
		log_error("server_data_cmd: server_ok failed");
		free(*buffer);
		*buffer = NULL;
		return -1;
	}

	for (completed = 0; size > completed; completed += (int) n)
	{
		n = read(sock, *buffer + completed, (size_t) (size - completed));
		if (n == -1)
		{
			if (errno == EINTR)
			{
				n = 0;
				continue;
			}
			log_sys_error("server_data_cmd: read");
			free(*buffer);
			*buffer = NULL;
			return -1;
		}
		if (n == 0)
		{
			log_error("server_data_cmd: premature EOF");
			free(*buffer);
			*buffer = NULL;
			return -1;
		}
	}

	(*buffer)[completed] = 0;

	if (server_check(sock))
	{
		log_error("server_data_cmd: server_check failed");
		free(*buffer);
		*buffer = NULL;
		return -1;
	}

	return 0;
}


int
server_help(int sock, int argc, char **argv)
{
	server_function_t *func;
	char buffer[RECV_BUFFER];

	if (argc > 0 && strncmp(argv[0], "help", 4))
	{
		server_reply(sock, "Unknown command");
	}
	server_reply(sock, "HELP:");

	for (func = server_functions; func->sf_name; ++func)
	{
		util_concat(buffer, sizeof buffer, func->sf_name, "\t", func->sf_help, NULL);
		server_reply(sock, "%s", buffer);
	}

	return 1;
}


int
server_table_dump(int sock, int argc, char **argv)
{
	char *dump = NULL;
	int len;
	int r = -1;
	
	if (argc != 2)
	{
		log_error("server_table_dump: server_table_dump needs exactly 2 arguments");
		goto error;
	}
		
	len = dbt_dump(&dump, argv[1]);

	log_debug("server_table_dump: table size: %d bytes", len);

	switch(len)
	{
	case 0:
		server_output(sock, server_table_empty, (int) strlen(server_table_empty));
		return 1;
	case -1:
		log_error("server_table_dump: dbt_dump failed");
		goto error;
	default:
		break;
	}

	if(server_output(sock, dump, len) == -1)
	{
		log_sys_error("server_table_dump: write");
	}
	else
	{
		r = 1; //OK
	}

error:
	if (dump)
	{
		free(dump);
	}
	
	return r;
}


int
server_greylist_dump(int sock, int argc, char **argv)
{
	char *dump = NULL;
	int len;
	int r = -1;

	len = greylist_dump(&dump);

	log_debug("server_greylist_dump: greylist size: %d bytes", len);

	switch(len)
	{
	case 0:
		server_output(sock, server_table_empty, (int) strlen(server_table_empty));
		return 1;
	case -1:
		log_error("server_greylist_dump: greylist_dump failed");
		goto error;
	default:
		break;
	}

	if(server_output(sock, dump, len) == -1)
	{
		log_sys_error("server_greylist_dump: write");
	}
	else
	{
		r = 1; //OK
	}

error:
	if (dump)
	{
		free(dump);
	}
	
	return r;
}


int
server_greylist_pass(int sock, int argc, char **argv)
{
	if (argc != 4)
	{
		server_reply(sock, "Usage: %s source from rcpt", argv[0]);
		return -1;
	}

	switch(greylist_pass(argv[1], argv[2], argv[3]))
	{
	case -1:
		log_error("server_greylist_pass: greylist_pass failed");
		return -1;
	case 0:
		server_reply(sock, "Not found");
	default:
		break;
	}

	return 1;
}


int
server_reload(int sock, int argc, char **argv)
{
	int rc;

	(void)sock;
	(void)argc;
	(void)argv;

	rc = proxy_reload();
#ifdef WITH_OPENSSL
	OPENSSL_thread_stop();
#endif
	if (rc != 0)
		return -1;
	return 1;
}


int
server_quit(int sock, int argc, char **argv)
{
	return 0;
}


int
server_dummy(int sock, int argc, char **argv)
{
	return 1;
}


static int
server_exec_cmd(int sock, char *cmd)
{
	int argc = 0;
	char *argv[MAXARGS];
	char *save, *p, *nil;
	server_function_t *sf;
	int r;

	log_debug("server_exec_cmd: %s", cmd);

	for (nil = cmd; (p = strtok_r(nil, " \t", &save)) && argc < MAXARGS; nil = NULL, ++argc)
	{
		argv[argc] = p;
	}

	if (argc == 0)
	{
		return 1;
	}

	if (argc == MAXARGS)
	{
		server_reply(sock, "Too many arguments");
		log_error("server_exec_cmd: Too many arguments");
		return -1;
	}

	sf = sht_lookup(&server_function_table, argv[0]);
	if (sf == NULL)
	{
		sf = sht_lookup(&server_function_table, "help");
		if (sf == NULL)
		{
			log_die(EX_SOFTWARE, "server_exec_cmd: help not found. This is impossible hence fatal.");
		}
	}

	r = sf->sf_callback(sock, argc, argv);
	switch (r)
	{
	case 0:
		server_reply(sock, "CLOSE");
		break;
	case -1:
		log_error("server_exec_cmd: %s failed", argv[0]);
		server_reply(sock, "ERROR");
		break;
	default:
		server_ok(sock);
		break;
	}

	return r;
}

static int
server_request(int sock)
{
	char cmd_buffer[RECV_BUFFER];
	ssize_t len;
	int r;

	len = read(sock, cmd_buffer, sizeof cmd_buffer - 1);
	if (len == -1)
	{
		log_sys_error("server_request: read");
		return -1;
	}

	if (len == 0)
	{
		return 0;
	}

	cmd_buffer[len] = 0;

	/*
	 * Strip trailing newlines/carriage returns
	 */
	while (len > 0 && (cmd_buffer[len - 1] == '\n' || cmd_buffer[len - 1] == '\r'))
	{
		cmd_buffer[--len] = 0;
	}

	/*
	 * No command specified
	 */
	if (len == 0)
	{
		return 0;
	}

	log_info("server: %s", cmd_buffer);

	r = server_exec_cmd(sock, cmd_buffer);
	if (r == -1)
	{
		log_error("server_request: server_exec_cmd failed");
	}

	return r;
}


static void *
server_main(void *arg)
{
	struct sockaddr_storage caddr;
	socklen_t len;
	int i;
	int ready;
	struct pollfd pfds[MAX_CLIENTS + 1];
	char *client_addr;

	(void) arg;

	/*
	 * Initialize client sockets
	 */
	for (i = 0; i < MAX_CLIENTS; ++i)
	{
		server_clients[i] = -1;
	}

	/*
	 * Main program loop
	 */
	while (server_is_running())
	{
		int has_free_slot = 0;

		for (i = 0; i < MAX_CLIENTS; ++i)
		{
			if (server_clients[i] == -1)
			{
				has_free_slot = 1;
			}
			pfds[i + 1].fd = server_clients[i];
			pfds[i + 1].events = POLLIN;
			pfds[i + 1].revents = 0;
		}

		pfds[0].fd = has_free_slot ? server_socket : -1;
		pfds[0].events = POLLIN;
		pfds[0].revents = 0;

		ready = poll(pfds, MAX_CLIENTS + 1, 500);
		if (ready == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			log_sys_error("server_main: poll");
			continue;
		}

		if (ready == 0)
		{
			continue;
		}

		/*
		 * New client connection
		 */
		if (pfds[0].revents & POLLIN)
		{
			for (i = 0; i < MAX_CLIENTS && server_clients[i] >= 0; ++i);

			if (i < MAX_CLIENTS)
			{
				len = sizeof caddr;
				server_clients[i] = accept(server_socket,
				    (struct sockaddr*) &caddr, &len);

				if (server_clients[i] == -1)
				{
					log_sys_error("server_main: accept");
				}
				else
				{
					client_addr = util_addrtostr(&caddr);
					if (client_addr)
					{
						log_info("server: new client connection from %s", client_addr);
						free(client_addr);
					}
					else
					{
						log_error("server_main: util_addrtostr failed");
					}
				}
			}
			else
			{
				log_error("server_main: client slots depleted");
			}
		}

		for (i = 0; i < MAX_CLIENTS; ++i)
		{
			if (server_clients[i] < 0)
			{
				continue;
			}

			if ((pfds[i + 1].revents & (POLLIN | POLLHUP | POLLERR)) == 0)
			{
				continue;
			}

			/*
			 * Handle request
			 */
			switch (server_request(server_clients[i]))
			{
			case -1:
				log_error("server_main: server_request failed");
				/* fall through */
			case 0:
				close(server_clients[i]);
				server_clients[i] = -1;
				break;
			default:
				break;
			}
		}
	}

	log_debug("server_main: shutdown");

	/*
	 * Close all sockets
	 */
	if (server_socket >= 0)
	{
		close(server_socket);
		server_socket = -1;
	}

	if (cf_control_socket && strncmp(cf_control_socket, "unix:", 5) == 0)
	{
		sock_unix_unlink(cf_control_socket);
	}

	for (i = 0; i < MAX_CLIENTS; ++i)
	{
		if (server_clients[i] >= 0)
		{
			close(server_clients[i]);
			server_clients[i] = -1;
		}
	}

#ifdef WITH_OPENSSL
	OPENSSL_thread_stop();
#endif

	pthread_exit(NULL);

	return NULL;
}


int
server_init(void)
{
	server_function_t *func;

	/*
	 * Don't start the server if server_socket is empty
	 */
	if (!cf_control_socket)
	{
		log_debug("server_init: server_socket is empty: exit");
		return 0;
	}

	/*
	 * Load function table
	 */
	if (sht_init(&server_function_table, FUNC_BUCKETS, NULL))
	{
		log_die(EX_SOFTWARE, "server_init: sht_init failed");
	}

	for (func = server_functions; func->sf_name; ++func)
	{
		if (sht_insert(&server_function_table, func->sf_name, func))
		{
			log_die(EX_SOFTWARE, "server_init: sht_insert failed");
		}
	}

	/*
	 * Create server socket
	 */
	server_socket = sock_listen(cf_control_socket, BACKLOG);
	if (server_socket == -1)
	{
		log_die(EX_SOFTWARE, "server_init: sock_listen failed");
	}

	/*
	 * Install SIGUSR2 handler and set running flag before starting thread
	 */
	if (util_signal(SIGUSR2, server_usr2))
	{
		log_die(EX_SOFTWARE, "server_init: util_signal failed");
	}

	pthread_mutex_lock(&server_mutex);
	server_running = 1;
	pthread_mutex_unlock(&server_mutex);

	/*
	 * Start server thread
	 */
	if (util_thread_create(&server_thread, server_main, NULL))
	{
		pthread_mutex_lock(&server_mutex);
		server_running = 0;
		pthread_mutex_unlock(&server_mutex);
		close(server_socket);
		server_socket = -1;
		log_error("server_init: util_thread_create failed");
		return -1;
	}
	server_started = 1;

	return 0;
}


void
server_clear(void)
{
	if (!server_started)
	{
		return;
	}

	pthread_mutex_lock(&server_mutex);
	server_running = 0;
	pthread_mutex_unlock(&server_mutex);
	server_started = 0;

	if (pthread_kill(server_thread, SIGUSR2))
	{
		log_sys_error("server_clear: pthread_kill");
	}

	util_thread_join(server_thread);

	/*
	 * Remove SIGUSR2 handler (to avoid an error on reload)
	 */
	if (util_signal(SIGUSR2, SIG_DFL))
	{
		log_error("server_clear: util_signal failed");
	}

	sht_clear(&server_function_table);

	return;
}
