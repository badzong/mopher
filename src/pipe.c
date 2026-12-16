#include <config.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#include <mopher.h>

static acl_action_type_t
pipe_socket(char *dest, const char *message, size_t size)
{
	int sock;
	size_t sent = 0;

	sock = sock_connect(dest);
	if (sock == -1)
	{
		log_error("pipe_socket: sock_connect failed");
		return ACL_ERROR;
	}

	while (sent < size)
	{
		ssize_t n = send(sock, message + sent, size - sent,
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
			log_sys_error("pipe_socket: send");
			close(sock);
			return ACL_ERROR;
		}
		if (n == 0)
		{
			log_error("pipe_socket: peer closed connection");
			close(sock);
			return ACL_ERROR;
		}
		sent += (size_t) n;
	}

	close(sock);

	return ACL_NONE;
}

static acl_action_type_t
pipe_exec(char *dest, const char *message, size_t size)
{
	FILE *fp;
	int status;

	fp = popen(dest, "w");
	if (fp == NULL)
	{
		log_sys_error("pipe_exec: popen");
		return ACL_ERROR;
	}

	if (size > 0 && fwrite(message, size, 1, fp) != 1)
	{
		log_sys_error("pipe_exec: fwrite");
		pclose(fp);
		return ACL_ERROR;
	}

	status = pclose(fp);
	if (status)
	{
		log_error("pipe_exec: command failed");
		return ACL_ERROR;
	}

	return ACL_NONE;
}


acl_action_type_t
pipe_action(milter_stage_t stage, char *stagename, var_t *mailspec, void *data,
	int depth)
{
	exp_t *exp = data;
	var_t *v;
	char *dest;
	char *message;
	int size;
	acl_action_type_t a = ACL_ERROR;

	v = exp_eval(exp, mailspec);
	if (v == NULL)
	{
		log_error("pipe_action: exp_eval failed");
		return ACL_ERROR;
	}

	if (v->v_type != VT_STRING || v->v_data == NULL)
	{
		log_error("pipe_action: bad expression in mail.acl");
		exp_free(v);
		return ACL_ERROR;
	}

	dest = v->v_data;
	log_message(LOG_INFO, mailspec, "pipe: %s", dest);

	size = milter_message(mailspec, &message);
	if (size == -1)
	{
		log_error("pipe_action: milter_message failed");
		exp_free(v);
		return ACL_ERROR;
	}

	if (strncmp(dest, "inet:", 5) == 0 || strncmp(dest, "unix:", 5) == 0)
	{
		a = pipe_socket(dest, message, (size_t) size);
	}
	else
	{
		a = pipe_exec(dest, message, (size_t) size);
	}

	free(message);
	exp_free(v);

	return a;
}
