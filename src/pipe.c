#include <config.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#include <mopher.h>

static int
pipe_sock_write_cb(const void *buf, size_t len, void *ctx)
{
	int sock = *(int *)ctx;
	const unsigned char *p = (const unsigned char *)buf;
	size_t sent = 0;

	while (sent < len) {
		ssize_t n = send(sock, p + sent, len - sent,
#ifdef MSG_NOSIGNAL
		    MSG_NOSIGNAL
#else
		    0
#endif
		);
		if (n == -1) {
			if (errno == EINTR)
				continue;
			log_sys_error("pipe_socket: send");
			return -1;
		}
		if (n == 0) {
			log_error("pipe_socket: peer closed connection");
			return -1;
		}
		sent += (size_t)n;
	}
	return 0;
}

static int
pipe_file_write_cb(const void *buf, size_t len, void *ctx)
{
	FILE *fp = (FILE *)ctx;

	if (len > 0 && fwrite(buf, len, 1, fp) != 1) {
		log_sys_error("pipe_exec: fwrite");
		return -1;
	}
	return 0;
}

static acl_action_type_t
pipe_socket(char *dest, msgbuf_t *mb)
{
	int sock;
	int r;

	sock = sock_connect(dest);
	if (sock == -1) {
		log_error("pipe_socket: sock_connect failed");
		return ACL_ERROR;
	}

	r = msgbuf_stream(mb, NULL, 0, MSGBUF_STREAM_RAW,
	    pipe_sock_write_cb, &sock, NULL);
	close(sock);

	return (r == 0) ? ACL_NONE : ACL_ERROR;
}

static acl_action_type_t
pipe_exec(char *dest, msgbuf_t *mb)
{
	FILE *fp;
	int status;

	fp = popen(dest, "w");
	if (fp == NULL) {
		log_sys_error("pipe_exec: popen");
		return ACL_ERROR;
	}

	if (msgbuf_stream(mb, NULL, 0, MSGBUF_STREAM_RAW,
	    pipe_file_write_cb, fp, NULL) != 0)
	{
		pclose(fp);
		return ACL_ERROR;
	}

	status = pclose(fp);
	if (status) {
		log_error("pipe_exec: command failed");
		return ACL_ERROR;
	}

	return ACL_NONE;
}

acl_action_type_t
pipe_action(proxy_stage_t stage, char *stagename, var_t *mailspec, void *data,
	int depth)
{
	exp_t *exp = data;
	var_t *v;
	char *dest;
	msgbuf_t *mb;
	acl_action_type_t a = ACL_ERROR;

	(void)stage;
	(void)stagename;
	(void)depth;

	v = exp_eval(exp, mailspec);
	if (v == NULL) {
		log_error("pipe_action: exp_eval failed");
		return ACL_ERROR;
	}

	if (v->v_type != VT_STRING || v->v_data == NULL) {
		log_error("pipe_action: bad expression in mail.acl");
		exp_free(v);
		return ACL_ERROR;
	}

	mb = proxy_get_msgbuf(mailspec);
	if (mb == NULL) {
		log_error("pipe_action: msgbuf not set");
		exp_free(v);
		return ACL_ERROR;
	}

	dest = v->v_data;
	log_message(LOG_INFO, mailspec, "pipe: %s", dest);

	if (strncmp(dest, "inet:", 5) == 0 || strncmp(dest, "unix:", 5) == 0)
		a = pipe_socket(dest, mb);
	else
		a = pipe_exec(dest, mb);

	exp_free(v);
	return a;
}
