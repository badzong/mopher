#define RSPAMD_PARSER_ONLY 1
#include "../../src/modules/rspamd.c"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	rspamd_result_t res;

	if (size > 65536)
		size = 65536;

	/* Fuzz full HTTP/1.1 + chunked + JSON parser */
	if (rspamd_parse_http_response((const char *)data, size, &res) == 0)
		rspamd_result_free(&res);

	/* Fuzz raw JSON parser directly as well */
	if (rspamd_parse_json((const char *)data, size, &res) == 0)
		rspamd_result_free(&res);

	return 0;
}
