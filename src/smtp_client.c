#include <config.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <log.h>
#include <smtp_client.h>
#include <smtp_proto.h>
#include <sock.h>
#include <util.h>

backend_tls_mode_t
smtp_parse_backend_tls_mode(const char *str)
{
	if (str == NULL || *str == '\0' || strcasecmp(str, "none") == 0 ||
	    strcmp(str, "0") == 0 || strcasecmp(str, "off") == 0)
		return BACKEND_TLS_NONE;
	if (strcasecmp(str, "opportunistic") == 0 || strcasecmp(str, "may") == 0)
		return BACKEND_TLS_OPPORTUNISTIC;
	if (strcasecmp(str, "starttls") == 0 || strcmp(str, "1") == 0 ||
	    strcasecmp(str, "encrypt") == 0)
		return BACKEND_TLS_STARTTLS;
	if (strcasecmp(str, "implicit") == 0 || strcasecmp(str, "smtps") == 0 ||
	    strcasecmp(str, "wrapper") == 0)
		return BACKEND_TLS_IMPLICIT;

	log_warning("smtp_client: unknown backend_tls mode '%s', defaulting to none",
	    str);
	return BACKEND_TLS_NONE;
}

static void
set_local_reply(smtp_reply_t *reply, int code, const char *xcode,
    const char *text)
{
	if (reply == NULL)
		return;
	reply->sr_code = code;
	snprintf(reply->sr_xcode, sizeof(reply->sr_xcode), "%s",
	    xcode ? xcode : "");
	snprintf(reply->sr_text, sizeof(reply->sr_text), "%s",
	    text ? text : "");
}

static void
parse_xcode_and_text(const char *src, smtp_reply_t *reply)
{
	const char *p = src;

	reply->sr_xcode[0] = '\0';

	/* Enhanced status code: X.Y.Z followed by space or end */
	if (isdigit((unsigned char)p[0]) && p[1] == '.') {
		const char *q = p + 2;
		int dots = 1;
		while (*q != '\0' && *q != ' ' && *q != '\t') {
			if (*q == '.')
				dots++;
			else if (!isdigit((unsigned char)*q)) {
				dots = -1;
				break;
			}
			q++;
		}
		if (dots == 2 && (size_t)(q - p) < sizeof(reply->sr_xcode)) {
			memcpy(reply->sr_xcode, p, (size_t)(q - p));
			reply->sr_xcode[q - p] = '\0';
			p = q;
			while (*p == ' ' || *p == '\t')
				p++;
		}
	}

	snprintf(reply->sr_text, sizeof(reply->sr_text), "%.*s",
	    (int)(sizeof(reply->sr_text) - 1), p);
}

#define SMTP_MAX_REPLY_LINES 128

static int
smtp_client_read_reply(smtp_client_t *sc, smtp_reply_t *reply, int parse_ehlo)
{
	char line[SMTP_MAX_LINE];
	size_t len;
	int first = 1;
	int code = 0;
	int lines = 0;
	int max_lines = (sc->sc_cfg.scc_max_reply_lines > 0) ?
	    sc->sc_cfg.scc_max_reply_lines : SMTP_MAX_REPLY_LINES;

	if (reply != NULL)
		memset(reply, 0, sizeof(*reply));

	for (;;) {
		int r;

		if (++lines > max_lines) {
			log_error("smtp_client_read_reply: too many multiline reply lines");
			return -1;
		}

		r = tls_conn_readline(&sc->sc_conn, line, sizeof(line),
		    &len, 0);
		if (r != TLS_LINE_OK) {
			log_error("smtp_client_read_reply: read failed (%d)", r);
			return -1;
		}

		if (len < 3 || !isdigit((unsigned char)line[0]) ||
		    !isdigit((unsigned char)line[1]) ||
		    !isdigit((unsigned char)line[2]))
		{
			log_error("smtp_client_read_reply: malformed reply: %s", line);
			return -1;
		}

		code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');

		if (parse_ehlo && !first && code == 250 && len > 4) {
			const char *cap = line + 4;
			if (strncasecmp(cap, "STARTTLS", 8) == 0 &&
			    (cap[8] == '\0' || cap[8] == ' '))
				sc->sc_cap_starttls = 1;
			else if (strncasecmp(cap, "XFORWARD", 8) == 0 &&
			    (cap[8] == '\0' || cap[8] == ' '))
				sc->sc_cap_xforward = 1;
			else if (strncasecmp(cap, "8BITMIME", 8) == 0 &&
			    (cap[8] == '\0' || cap[8] == ' '))
				sc->sc_cap_8bitmime = 1;
			else if (strncasecmp(cap, "SMTPUTF8", 8) == 0 &&
			    (cap[8] == '\0' || cap[8] == ' '))
				sc->sc_cap_smtputf8 = 1;
		}

		if (reply != NULL) {
			reply->sr_code = code;
			if (len > 4)
				parse_xcode_and_text(line + 4, reply);
			else
				reply->sr_text[0] = '\0';
		}

		first = 0;

		/* Multi-line continuation has '-' at index 3 */
		if (len >= 4 && line[3] == '-')
			continue;

		return code;
	}
}

static int
smtp_client_ehlo(smtp_client_t *sc, smtp_reply_t *reply)
{
	const char *helo = (sc->sc_cfg.scc_helo_name && *sc->sc_cfg.scc_helo_name) ?
	    sc->sc_cfg.scc_helo_name : "localhost";

	sc->sc_cap_starttls = 0;
	sc->sc_cap_xforward = 0;
	sc->sc_cap_8bitmime = 0;
	sc->sc_cap_smtputf8 = 0;

	if (tls_conn_printf(&sc->sc_conn, "EHLO %s\r\n", helo) != 0)
		return -1;

	return smtp_client_read_reply(sc, reply, 1);
}

void
smtp_client_init(smtp_client_t *sc, const smtp_client_cfg_t *cfg,
    const smtp_peer_meta_t *peer)
{
	memset(sc, 0, sizeof(*sc));
	tls_conn_init(&sc->sc_conn, -1, 1);
	if (cfg != NULL)
		sc->sc_cfg = *cfg;
	if (peer != NULL)
		sc->sc_peer = *peer;
}

void
smtp_client_close(smtp_client_t *sc, int send_quit)
{
	smtp_reply_t dummy;

	if (sc == NULL)
		return;

	if (sc->sc_connected && send_quit && sc->sc_conn.tc_fd >= 0) {
		if (tls_conn_write_all(&sc->sc_conn, "QUIT\r\n", 6) == 0)
			smtp_client_read_reply(sc, &dummy, 0);
	}

	tls_conn_close(&sc->sc_conn);
	sc->sc_connected = 0;
}

static int
smtp_client_helo(smtp_client_t *sc, smtp_reply_t *reply)
{
	const char *helo = (sc->sc_cfg.scc_helo_name && *sc->sc_cfg.scc_helo_name) ?
	    sc->sc_cfg.scc_helo_name : "localhost";

	sc->sc_cap_starttls = 0;
	sc->sc_cap_xforward = 0;
	sc->sc_cap_8bitmime = 0;
	sc->sc_cap_smtputf8 = 0;

	if (tls_conn_printf(&sc->sc_conn, "HELO %s\r\n", helo) != 0)
		return -1;

	return smtp_client_read_reply(sc, reply, 0);
}

static int
smtp_client_connect_inner(smtp_client_t *sc, int allow_starttls,
    smtp_reply_t *err_reply)
{
	int fd = -1;
	int code;
	smtp_reply_t reply;

	if (sc->sc_cfg.scc_uri != NULL && *sc->sc_cfg.scc_uri != '\0')
		fd = sock_connect((char *)sc->sc_cfg.scc_uri);
	else if (sc->sc_cfg.scc_rr != NULL)
		fd = sock_connect_rr(sc->sc_cfg.scc_rr);

	if (fd < 0) {
		log_error("smtp_client_connect: failed to connect to backend");
		set_local_reply(err_reply, 451, "4.4.1",
		    "Temporary backend connection error");
		return -1;
	}

	tls_conn_init(&sc->sc_conn, fd, 1);
	if (sc->sc_cfg.scc_timeout > 0)
		tls_conn_set_timeout(&sc->sc_conn, sc->sc_cfg.scc_timeout);

	/* Optional HAProxy PROXY v1 header (must precede TLS and 220 banner) */
	if (sc->sc_cfg.scc_proxy_proto) {
		char pbuf[256];
		int n = smtp_format_proxy_v1(pbuf, sizeof(pbuf),
		    sc->sc_peer.spm_src_addr, sc->sc_peer.spm_dst_addr);
		if (n < 0 || tls_conn_write_all(&sc->sc_conn, pbuf, (size_t)n) != 0) {
			log_error("smtp_client_connect: failed sending PROXY header");
			set_local_reply(err_reply, 451, "4.4.2",
			    "Temporary backend protocol error");
			goto error;
		}
	}

	/* Implicit TLS (SMTPS) to backend */
	if (sc->sc_cfg.scc_tls_mode == BACKEND_TLS_IMPLICIT) {
		if (sc->sc_cfg.scc_handshake_timeout > 0)
			tls_conn_set_timeout(&sc->sc_conn,
			    sc->sc_cfg.scc_handshake_timeout);
		if (sc->sc_cfg.scc_tls_ctx == NULL ||
		    tls_conn_connect(&sc->sc_conn, sc->sc_cfg.scc_tls_ctx,
		    sc->sc_cfg.scc_sni_host, sc->sc_cfg.scc_tls_verify) != 0)
		{
			log_error("smtp_client_connect: backend implicit TLS failed");
			set_local_reply(err_reply, 451, "4.7.5",
			    "Backend TLS handshake failed");
			goto error;
		}
		if (sc->sc_cfg.scc_timeout > 0)
			tls_conn_set_timeout(&sc->sc_conn, sc->sc_cfg.scc_timeout);
	}

	/* Read 220 greeting */
	code = smtp_client_read_reply(sc, &reply, 0);
	if (code != 220) {
		log_error("smtp_client_connect: unexpected banner code %d", code);
		if (err_reply != NULL) {
			if (code >= 400)
				*err_reply = reply;
			else
				set_local_reply(err_reply, 451, "4.4.2",
				    "Backend greeting failed");
		}
		goto error;
	}

	/* Send EHLO (with RFC 5321 HELO fallback if backend returns 500/502) */
	code = smtp_client_ehlo(sc, &reply);
	if (code == 500 || code == 502) {
		log_info("smtp_client_connect: backend rejected EHLO (%d), falling back to HELO",
		    code);
		code = smtp_client_helo(sc, &reply);
	}
	if (code != 250) {
		log_error("smtp_client_connect: EHLO/HELO rejected (%d)", code);
		if (err_reply != NULL) {
			if (code >= 400)
				*err_reply = reply;
			else
				set_local_reply(err_reply, 451, "4.4.2",
				    "Backend EHLO failed");
		}
		goto error;
	}

	/* Backend STARTTLS (required or opportunistic) */
	if (sc->sc_cfg.scc_tls_mode == BACKEND_TLS_STARTTLS ||
	    (allow_starttls &&
	     sc->sc_cfg.scc_tls_mode == BACKEND_TLS_OPPORTUNISTIC &&
	     sc->sc_cap_starttls))
	{
		int opportunistic =
		    (sc->sc_cfg.scc_tls_mode == BACKEND_TLS_OPPORTUNISTIC);

		if (!sc->sc_cap_starttls) {
			log_error("smtp_client_connect: backend does not support STARTTLS");
			set_local_reply(err_reply, 451, "4.7.5",
			    "Backend STARTTLS required but unsupported");
			goto error;
		}

		if (tls_conn_write_all(&sc->sc_conn, "STARTTLS\r\n", 10) != 0) {
			if (opportunistic)
				goto opp_fallback;
			set_local_reply(err_reply, 451, "4.7.5",
			    "Backend STARTTLS write failed");
			goto error;
		}

		code = smtp_client_read_reply(sc, &reply, 0);
		if (code != 220) {
			log_warning("smtp_client_connect: backend STARTTLS rejected (%d)",
			    code);
			if (opportunistic)
				goto opp_fallback;
			set_local_reply(err_reply, 451, "4.7.5",
			    "Backend STARTTLS rejected");
			goto error;
		}

		if (sc->sc_cfg.scc_handshake_timeout > 0)
			tls_conn_set_timeout(&sc->sc_conn,
			    sc->sc_cfg.scc_handshake_timeout);
		if (sc->sc_cfg.scc_tls_ctx == NULL ||
		    tls_conn_connect(&sc->sc_conn, sc->sc_cfg.scc_tls_ctx,
		    sc->sc_cfg.scc_sni_host, sc->sc_cfg.scc_tls_verify) != 0)
		{
			log_warning("smtp_client_connect: backend STARTTLS handshake failed");
			if (opportunistic)
				goto opp_fallback;
			set_local_reply(err_reply, 451, "4.7.5",
			    "Backend STARTTLS handshake failed");
			goto error;
		}
		if (sc->sc_cfg.scc_timeout > 0)
			tls_conn_set_timeout(&sc->sc_conn, sc->sc_cfg.scc_timeout);

		/* Re-issue EHLO over TLS per RFC 3207 */
		code = smtp_client_ehlo(sc, &reply);
		if (code != 250) {
			log_error("smtp_client_connect: post-TLS EHLO rejected (%d)",
			    code);
			if (opportunistic)
				goto opp_fallback;
			set_local_reply(err_reply, 451, "4.4.2",
			    "Backend post-TLS EHLO failed");
			goto error;
		}
	}

	/* Optional Postfix XFORWARD */
	if (sc->sc_cfg.scc_xforward && sc->sc_cap_xforward) {
		char xfbuf[2048];
		int n = smtp_format_xforward(xfbuf, sizeof(xfbuf),
		    sc->sc_peer.spm_hostname, sc->sc_peer.spm_hostaddr,
		    sc->sc_peer.spm_is_ipv6, sc->sc_peer.spm_protocol,
		    sc->sc_peer.spm_helo, sc->sc_peer.spm_id);
		if (n > 0) {
			if (tls_conn_write_all(&sc->sc_conn, xfbuf, (size_t)n) != 0) {
				set_local_reply(err_reply, 451, "4.4.2",
				    "Backend XFORWARD write failed");
				goto error;
			}
			code = smtp_client_read_reply(sc, &reply, 0);
			if (code != 250) {
				log_warning("smtp_client_connect: XFORWARD returned %d: %s",
				    code, reply.sr_text);
			}
		}
	}

	sc->sc_connected = 1;
	return 0;

opp_fallback:
	tls_conn_close(&sc->sc_conn);
	sc->sc_connected = 0;
	return -2;

error:
	tls_conn_close(&sc->sc_conn);
	sc->sc_connected = 0;
	return -1;
}

int
smtp_client_connect(smtp_client_t *sc, smtp_reply_t *err_reply)
{
	int r;

	if (sc == NULL)
		return -1;
	if (sc->sc_connected)
		return 0;

	r = smtp_client_connect_inner(sc, 1, err_reply);
	if (r == -2) {
		log_warning("smtp_client_connect: opportunistic STARTTLS failed, retrying plaintext");
		r = smtp_client_connect_inner(sc, 0, err_reply);
	}
	return r;
}

int
smtp_client_mail(smtp_client_t *sc, const char *from, const char *esmtp,
    smtp_reply_t *reply)
{
	int r;

	if (sc == NULL || !sc->sc_connected)
		return -1;

	if (esmtp != NULL && *esmtp != '\0')
		r = tls_conn_printf(&sc->sc_conn, "MAIL FROM:<%s> %s\r\n",
		    from ? from : "", esmtp);
	else
		r = tls_conn_printf(&sc->sc_conn, "MAIL FROM:<%s>\r\n",
		    from ? from : "");

	if (r != 0)
		return -1;

	return smtp_client_read_reply(sc, reply, 0);
}

int
smtp_client_rcpt(smtp_client_t *sc, const char *rcpt, const char *esmtp,
    smtp_reply_t *reply)
{
	int r;

	if (sc == NULL || !sc->sc_connected || rcpt == NULL)
		return -1;

	if (esmtp != NULL && *esmtp != '\0')
		r = tls_conn_printf(&sc->sc_conn, "RCPT TO:<%s> %s\r\n",
		    rcpt, esmtp);
	else
		r = tls_conn_printf(&sc->sc_conn, "RCPT TO:<%s>\r\n", rcpt);

	if (r != 0)
		return -1;

	return smtp_client_read_reply(sc, reply, 0);
}

int
smtp_client_rset(smtp_client_t *sc, smtp_reply_t *reply)
{
	if (sc == NULL || !sc->sc_connected)
		return -1;

	if (tls_conn_write_all(&sc->sc_conn, "RSET\r\n", 6) != 0)
		return -1;

	return smtp_client_read_reply(sc, reply, 0);
}

static int
smtp_client_replay_envelope(smtp_client_t *sc, msgbuf_t *mb,
    smtp_reply_t *reply)
{
	int code;
	size_t i;

	code = smtp_client_mail(sc, mb->mb_from, mb->mb_from_esmtp, reply);
	if (code != 250)
		return (code < 0) ? -1 : code;

	for (i = 0; i < mb->mb_rcpt_count; i++) {
		code = smtp_client_rcpt(sc, mb->mb_rcpts[i].mr_addr,
		    mb->mb_rcpts[i].mr_esmtp, reply);
		if (code != 250 && code != 251)
			return (code < 0) ? -1 : code;
	}

	msgbuf_mark_rcpts_sent(mb);
	return 250;
}

static int
smtp_client_prepare_data(smtp_client_t *sc, msgbuf_t *mb, smtp_reply_t *reply)
{
	int code;
	size_t i;

	if (!sc->sc_connected || !tls_conn_peer_alive(&sc->sc_conn))
		return -2; /* needs reconnect */

	if (mb->mb_env_state == MSGBUF_ENV_NEEDS_RSET) {
		code = smtp_client_rset(sc, reply);
		if (code != 250)
			return (code < 0 || code == 421) ? -2 : code;

		code = smtp_client_replay_envelope(sc, mb, reply);
		if (code != 250)
			return (code < 0 || code == 421) ? -2 : code;
	} else if (mb->mb_env_state == MSGBUF_ENV_ADDED_RCPT) {
		for (i = 0; i < mb->mb_rcpt_count; i++) {
			if (mb->mb_rcpts[i].mr_sent_backend)
				continue;
			code = smtp_client_rcpt(sc, mb->mb_rcpts[i].mr_addr,
			    mb->mb_rcpts[i].mr_esmtp, reply);
			if (code != 250 && code != 251)
				return (code < 0 || code == 421) ? -2 : code;
			mb->mb_rcpts[i].mr_sent_backend = 1;
		}
		mb->mb_env_state = MSGBUF_ENV_CLEAN;
	}

	if (tls_conn_write_all(&sc->sc_conn, "DATA\r\n", 6) != 0)
		return -2;

	code = smtp_client_read_reply(sc, reply, 0);
	if (code < 0 || code == 421)
		return -2;

	return code;
}

static int
smtp_client_stream_cb(const void *buf, size_t len, void *ctx)
{
	smtp_client_t *sc = (smtp_client_t *)ctx;
	return tls_conn_write_all(&sc->sc_conn, buf, len);
}

int
smtp_client_deliver(smtp_client_t *sc, msgbuf_t *mb,
    const char *received_hdr, size_t received_len, smtp_reply_t *reply)
{
	int code;
	int ended_crlf = 0;

	if (sc == NULL || mb == NULL)
		return -1;

	sc->sc_queue_id[0] = '\0';

	if (mb->mb_rcpt_count == 0) {
		set_local_reply(reply, 554, "5.5.1", "No valid recipients");
		return 554;
	}

	code = smtp_client_prepare_data(sc, mb, reply);
	if (code == -2) {
		/*
		 * Backend dropped idle connection (e.g. during slow DATA or EOM tarpit):
		 * transparently reconnect and replay the validated envelope.
		 */
		log_info("smtp_client_deliver: reconnecting to backend before DATA");
		smtp_client_close(sc, 0);
		if (smtp_client_connect(sc, reply) != 0)
			return -1;

		code = smtp_client_replay_envelope(sc, mb, reply);
		if (code != 250)
			return (code < 0) ? -1 : code;

		if (tls_conn_write_all(&sc->sc_conn, "DATA\r\n", 6) != 0) {
			set_local_reply(reply, 451, "4.4.2",
			    "Backend DATA write failed");
			return -1;
		}

		code = smtp_client_read_reply(sc, reply, 0);
	}

	if (code != 354) {
		if (code < 0)
			set_local_reply(reply, 451, "4.4.2",
			    "Backend DATA failed");
		return (code < 0) ? -1 : code;
	}

	/* Stream optional Received: + headers + body with RFC 5321 dot-stuffing */
	if (msgbuf_stream(mb, received_hdr, received_len,
	    MSGBUF_STREAM_DOTSTUFF, smtp_client_stream_cb, sc,
	    &ended_crlf) != 0)
	{
		log_error("smtp_client_deliver: msgbuf_stream failed");
		set_local_reply(reply, 451, "4.4.2",
		    "Backend message transfer failed");
		smtp_client_close(sc, 0);
		return -1;
	}

	/* Terminate DATA with .\r\n (preceded by \r\n if body didn't end with CRLF) */
	if (ended_crlf) {
		if (tls_conn_write_all(&sc->sc_conn, ".\r\n", 3) != 0) {
			set_local_reply(reply, 451, "4.4.2",
			    "Backend EOM write failed");
			smtp_client_close(sc, 0);
			return -1;
		}
	} else {
		if (tls_conn_write_all(&sc->sc_conn, "\r\n.\r\n", 5) != 0) {
			set_local_reply(reply, 451, "4.4.2",
			    "Backend EOM write failed");
			smtp_client_close(sc, 0);
			return -1;
		}
	}

	code = smtp_client_read_reply(sc, reply, 0);
	if (code < 0) {
		set_local_reply(reply, 451, "4.4.2",
		    "Backend EOM reply failed");
		smtp_client_close(sc, 0);
		return -1;
	}

	if (code == 250 && reply != NULL) {
		smtp_extract_queue_id(reply->sr_text, sc->sc_queue_id,
		    sizeof(sc->sc_queue_id));
	}

	return code;
}
