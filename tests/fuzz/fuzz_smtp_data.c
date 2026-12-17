#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <config.h>
#include <msgbuf.h>
#include <smtp_proto.h>

static int
fuzz_on_header(const char *name, const char *value, const char *raw_line,
    size_t raw_len, void *ctx)
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	(void)msgbuf_append_raw_header(mb, name, value, raw_line, raw_len);
	return 0;
}

static int
fuzz_on_body(const char *data, size_t len, void *ctx)
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	(void)msgbuf_body_append(mb, data, len);
	return 0;
}

static int
fuzz_sink_write(const void *buf, size_t len, void *ctx)
{
	size_t *total = (size_t *)ctx;
	(void)buf;
	*total += len;
	return 0;
}

static void
run_data_fuzz(const uint8_t *data, size_t size, int strict_crlf)
{
	msgbuf_t *mb;
	smtp_data_parser_t dp;
	const uint8_t *p = data;
	const uint8_t *end = data + size;
	const char *hdrs = NULL;
	const char *body = NULL;
	size_t hdrs_len = 0, body_len = 0, streamed = 0;
	int ended_crlf = 0;

	mb = msgbuf_create(64 * 1024, 128 * 1024, 32 * 1024, NULL);
	if (mb == NULL)
		return;

	smtp_data_parser_init(&dp, 32 * 1024, strict_crlf,
	    fuzz_on_header, fuzz_on_body, mb);
	smtp_data_parser_set_max_headers(&dp, 128);

	while (p < end) {
		const uint8_t *nl = (const uint8_t *)memchr(p, '\n', (size_t)(end - p));
		size_t line_len;
		smtp_data_status_t st;

		if (nl != NULL)
			line_len = (size_t)(nl - p + 1);
		else
			line_len = (size_t)(end - p);

		if (line_len > SMTP_MAX_LINE)
			line_len = SMTP_MAX_LINE;

		st = smtp_data_parser_line(&dp, (const char *)p, line_len);
		p += line_len;

		if (st == SMTP_DATA_EOM || st == SMTP_DATA_ERR)
			break;
	}

	smtp_data_parser_clear(&dp);

	(void)msgbuf_headers_serialize(mb, &hdrs, &hdrs_len);
	(void)msgbuf_body_view(mb, &body, &body_len);
	(void)msgbuf_stream(mb, "Received: test\r\n", 16,
	    MSGBUF_STREAM_DOTSTUFF, fuzz_sink_write, &streamed, &ended_crlf);

	msgbuf_delete(mb);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > 65536)
		size = 65536;

	run_data_fuzz(data, size, 0);
	run_data_fuzz(data, size, 1);
	return 0;
}
