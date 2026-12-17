#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <mopher.h>

static const char encoder[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Compile-time constant decode table: thread-safe, signed int8_t (-1 = invalid) */
static const int8_t decoder[256] = {
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
	52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
	-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
	15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
	-1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
	41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
	-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
};

static int
base64_encsize(int size)
{
	if (size < 0 || size > (INT_MAX / 4) * 3 - 2)
	{
		return -1;
	}
	return 4 * ((size + 2) / 3);
}

int
base64_encode(char *dest, int size, unsigned char *src, int slen)
{
	int dlen, i, j;
	uint32_t a, b, c, triple;

	// Sanity checks
	if (src == NULL || dest == NULL || size <= 0 || slen < 0)
	{
		return -1;
	}

	dlen = base64_encsize(slen);
	if (dlen < 0 || dlen + 1 > size)
	{
		return -1;
	}
	if (slen == 0)
	{
		dest[0] = 0;
		return 0;
	}

	for (i = 0, j = 0; i < slen;)
	{
		a = src[i++];

		// b and c may be off limit
		b = i < slen ? src[i++] : 0;
		c = i < slen ? src[i++] : 0;

		triple = (a << 16) + (b << 8) + c;

		dest[j++] = encoder[(triple >> 18) & 0x3F];
		dest[j++] = encoder[(triple >> 12) & 0x3F];
		dest[j++] = encoder[(triple >> 6) & 0x3F];
		dest[j++] = encoder[triple & 0x3F];
	}

	// Pad zeroes at the end
	switch (slen % 3)
	{
	case 1:
		dest[j - 2] = '=';
		/* fall through */
	case 2:
		dest[j - 1] = '=';
		break;
	default:
		break;
	}

	// Always add \0
	dest[j] = 0;

	return dlen;
}

char *
base64_enc_malloc(unsigned char *src, int slen)
{
	int size;
	char *buffer;

	if (src == NULL || slen < 0)
	{
		return NULL;
	}

	size = base64_encsize(slen);
	if (size < 0 || size >= INT_MAX)
	{
		return NULL;
	}
	size += 1;

	buffer = (char *) malloc((size_t) size);
	if (buffer == NULL)
	{
		return NULL;
	}

	if (base64_encode(buffer, size, src, slen) == -1)
	{
		free(buffer);
		return NULL;
	}

	return buffer;
}

static int
base64_decsize_len(const char *src, size_t slen)
{
	size_t pad = 0;
	size_t size;

	if (src == NULL || slen == 0)
	{
		return 0;
	}

	while (pad < slen && src[slen - pad - 1] == '=')
	{
		++pad;
	}
	if (pad > 2)
	{
		slen -= pad - 2;
		pad = 2;
	}
	if (slen == 0 || (slen % 4) != 0)
	{
		return -1;
	}
	size = (slen / 4) * 3;
	if (pad > size || size - pad > (size_t) INT_MAX)
	{
		return -1;
	}

	return (int) (size - pad);
}


int
base64_decode(unsigned char *dest, int size, char *src)
{
	size_t slen, padlen, i;
	int dlen, j;
	int8_t da, db, dc, dd;
	uint32_t triple;

	// Sanity checks
	if (src == NULL || dest == NULL || size < 0)
	{
		return -1;
	}

	slen = strlen(src);
	if (slen == 0)
	{
		if (size > 0)
		{
			dest[0] = 0;
			return 0;
		}
		return -1;
	}

	// Count trailing pad characters safely.
	for (padlen = 0; padlen < slen && src[slen - padlen - 1] == '='; ++padlen);
	if (padlen == slen)
	{
		return -1;
	}
	if (padlen > 2)
	{
		slen -= padlen - 2;
		padlen = 2;
	}
	if (slen == 0 || (slen % 4) != 0)
	{
		return -1;
	}

	{
		size_t raw = (slen / 4) * 3;
		if (padlen > raw || raw - padlen > (size_t) INT_MAX)
		{
			return -1;
		}
		dlen = (int) (raw - padlen);
	}
	if (dlen < 0 || dlen > size)
	{
		return -1;
	}

	for (i = 0, j = 0; i < slen;)
	{
		da = decoder[(unsigned char) src[i++]];
		db = decoder[(unsigned char) src[i++]];
		dc = decoder[(unsigned char) src[i++]];
		dd = decoder[(unsigned char) src[i++]];

		// Sextet 3 and 4 may be zero at the end
		if (i == slen)
		{
			if (src[slen - 1] == '=')
			{
				dd = 0;
				if (src[slen - 2] == '=')
				{
					dc = 0;
				}
			}
		}

		// Non-Base64 char
		if (da < 0 || db < 0 || dc < 0 || dd < 0)
		{
			return -1;
		}

		triple = ((uint32_t) da << 18) | ((uint32_t) db << 12) |
		         ((uint32_t) dc << 6) | (uint32_t) dd;

		if (j < dlen) dest[j++] = (unsigned char) ((triple >> 16) & 0xFF);
		if (j < dlen) dest[j++] = (unsigned char) ((triple >> 8) & 0xFF);
		if (j < dlen) dest[j++] = (unsigned char) (triple & 0xFF);
	}

	return dlen;
}

unsigned char *
base64_dec_malloc(char *src, int *size)
{
	unsigned char *buffer;
	int dlen;

	if (src == NULL || size == NULL)
	{
		return NULL;
	}

	dlen = base64_decsize_len(src, strlen(src));
	if (dlen < 0 || dlen >= INT_MAX)
	{
		return NULL;
	}

	*size = dlen + 1;
	buffer = (unsigned char *) malloc((size_t) *size);
	if (buffer == NULL)
	{
		return NULL;
	}

	*size = base64_decode(buffer, *size, src);
	if (*size == -1)
	{
		free(buffer);
		return NULL;
	}
	buffer[*size] = 0;

	return buffer;
}

static var_t *
base64_enc_symbol(int argc, void **argv)
{
	char *buffer;

	if (argc < 1 || argv == NULL || argv[0] == NULL)
	{
		return EXP_EMPTY;
	}

	buffer = base64_enc_malloc((unsigned char *) argv[0], (int) strlen(argv[0]));
	if (buffer == NULL)
	{
		log_error("base64_enc_symbol: base64_enc_malloc failed");
		return NULL;
	}

	return var_create(VT_STRING, NULL, buffer, VF_EXP_FREE);
}


static var_t *
base64_dec_symbol(int argc, void **argv)
{
	var_t *v;

	if (argc < 1 || argv == NULL || argv[0] == NULL)
	{
		return EXP_EMPTY;
	}

	v = var_scan(VT_BLOB, NULL, argv[0]);
	if (v == NULL)
	{
		log_error("base64_dec_symbol: var_scan failed");
		return NULL;
	}

	v->v_flags |= VF_EXP_FREE;

	return v;
}


int
base64_init(void)
{
	acl_function_register("base64", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = base64_enc_symbol }, VT_STRING, VT_NULL);
	acl_function_register("base64_decode", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = base64_dec_symbol }, VT_STRING, VT_NULL);

	return 0;
}

#ifdef DEBUG

struct base64_testcase {
	char *dec;
	char *enc;
	int fail;
	int reverse;
};

struct base64_testcase cases[] = {
	{"MQ==", "1", 0, 1},
	{"MTI=", "12", 0, 1},
	{"MTIz", "123", 0, 1},
	{"MTIzNA==", "1234", 0, 1},
	{"SGVsbG8gV29ybGQ=", "Hello World", 0, 1},
	{"aGVsbG8gd29ybGQ=", "hello world", 0, 1},
	{"Zm9vYmFy", "foobar", 0, 1},
	{"YmFyZm9v", "barfoo", 0, 1},
	{"dGVzdA==", "test", 0, 1},

	// Edge cases & security regressions
	{"", "", 0, 1},
	{"====", NULL, 1, 0},
	{"dGVzdA===", "test", 0, 0},
	{"dGVzdA====", "test", 0, 0},
	{"=", NULL, 1, 0},
	{"==", NULL, 1, 0},
	{"-", NULL, 1, 0},
	{"\x80\x81\x82\x83", NULL, 1, 0},
	{"\xff\xff\xff\xff", NULL, 1, 0},
	{"dGVzd=A==", NULL, 1, 0},
	{"dGVzd=A=", NULL, 1, 0},
	{"d-GVzdA==", NULL, 1, 0},
	{"dGVzdA.=", NULL, 1, 0},
	{"GVzdA==", NULL, 1, 0},
	{NULL, NULL, 0, 0}
};

void
base64_test(int n)
{
	int i;
	char buffer[1024];
	unsigned char bin_in[] = {0x00, 0xff, 0x00, 0x41, 0x80, 0x7f, 0x00};
	unsigned char bin_out[16];
	struct base64_testcase *tc;
	char *p;

	// Encode and decode n
	TEST_ASSERT(base64_encode(buffer, sizeof buffer, (void *) &n, sizeof n) > 0);
	TEST_ASSERT(base64_decode((void *) &i, sizeof i, buffer) == (int) sizeof i);
	TEST_ASSERT(i == n);

	// Binary data with embedded NULs and high-bit bytes
	TEST_ASSERT(base64_encode(buffer, sizeof buffer, bin_in, sizeof bin_in) > 0);
	TEST_ASSERT(base64_decode(bin_out, sizeof bin_in, buffer) == (int) sizeof bin_in);
	TEST_ASSERT(memcmp(bin_in, bin_out, sizeof bin_in) == 0);

	// Destination buffer too small must fail
	TEST_ASSERT(base64_decode(bin_out, sizeof bin_in - 1, buffer) == -1);
	TEST_ASSERT(base64_encode(buffer, 4, bin_in, sizeof bin_in) == -1);

	for (tc = cases; tc->dec; ++tc)
	{
		// Decode
		p = (char *) base64_dec_malloc(tc->dec, &i);
		if (tc->fail)
		{
			TEST_ASSERT(p == NULL);
			continue;
		}

		TEST_ASSERT(p != NULL);
		TEST_ASSERT((size_t) i == strlen(tc->enc));
		TEST_ASSERT(strncmp(p, tc->enc, strlen(tc->enc)) == 0);
		free(p);

		// Encode
		if (tc->reverse)
		{
			p = base64_enc_malloc((unsigned char *) tc->enc, strlen(tc->enc));
			TEST_ASSERT(p != NULL);
			TEST_ASSERT(strcmp(p, tc->dec) == 0);
			free(p);
		}
	}

	return;
}

#endif
