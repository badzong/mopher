#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <config.h>
#include <smtp_proto.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	smtp_cmd_t cmd;
	char qid[128];
	char fmt[1024];
	char *zstr;

	if (size > SMTP_MAX_LINE * 2)
		size = SMTP_MAX_LINE * 2;

	/* Fuzz bare CR/LF checker and command parser in all strictness modes */
	(void)smtp_check_bare_crlf((const char *)data, size);
	(void)smtp_parse_command_ex((const char *)data, size, 0, 0, &cmd);
	(void)smtp_parse_command_ex((const char *)data, size, 1, 0, &cmd);
	(void)smtp_parse_command_ex((const char *)data, size, 0, 1, &cmd);
	(void)smtp_parse_command_ex((const char *)data, size, 1, 1, &cmd);

	/* Fuzz NUL-terminated helpers (queue ID extractor & XFORWARD/Received formatters) */
	zstr = (char *)malloc(size + 1);
	if (zstr != NULL) {
		memcpy(zstr, data, size);
		zstr[size] = '\0';

		(void)smtp_extract_queue_id(zstr, qid, sizeof(qid));
		(void)smtp_format_xforward(fmt, sizeof(fmt),
		    zstr, "198.51.100.1", 0, "ESMTPS", zstr, "id123");
		(void)smtp_format_received(fmt, sizeof(fmt),
		    zstr, zstr, "198.51.100.1", "mx.example.org", "ESMTPS",
		    "id123", zstr, "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256);
		free(zstr);
	}

	return 0;
}
