#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <mopher.h>

blob_t
blob_size(blob_t datlen)
{
	if (datlen < 0 || datlen > LONG_MAX - (blob_t) sizeof (blob_t))
	{
		return -1;
	}
	return datlen + (blob_t) sizeof (blob_t);
}

static blob_t
blob_read_size(const void *b)
{
	blob_t sz;
	memcpy(&sz, b, sizeof sz);
	return sz;
}

blob_t
blob_data_size(blob_t *b)
{
	blob_t sz;

	if (b == NULL)
	{
		return 0;
	}

	sz = blob_read_size(b);
	if (sz < (blob_t) sizeof (blob_t))
	{
		return 0;
	}

	return sz - (blob_t) sizeof (blob_t);
}

void *
blob_data(blob_t *b)
{
	char *p = (char *) b;

	if (b == NULL)
	{
		return NULL;
	}

	return p + sizeof (blob_t);
}

int
blob_init(void *buffer, blob_t buflen, void *data, blob_t datlen)
{
	blob_t size;

	if (buffer == NULL || datlen < 0 || (datlen > 0 && data == NULL))
	{
		return -1;
	}

	size = blob_size(datlen);
	if (size < 0 || size > buflen)
	{
		log_error("blob_init: buffer exhausted");
		return -1;
	}

	memcpy(buffer, &size, sizeof size);
	if (datlen > 0)
	{
		memcpy((char *) buffer + sizeof (blob_t), data, (size_t) datlen);
	}

	return 0;
}

blob_t *
blob_create(void *data, blob_t datlen)
{
	blob_t *b;
	blob_t size;

	if (datlen < 0 || (datlen > 0 && data == NULL))
	{
		return NULL;
	}

	size = blob_size(datlen);
	if (size < 0)
	{
		return NULL;
	}

	b = malloc((size_t) size);
	if (b == NULL)
	{
		log_sys_error("blob_create: malloc");
		return NULL;
	}

	if (blob_init(b, size, data, datlen))
	{
		log_error("blob_create: blob_init failed");
		free(b);
		return NULL;
	}

	return b;
}

int
blob_copy(void *buffer, blob_t size, blob_t *b)
{
	blob_t bsz;

	if (buffer == NULL || b == NULL)
	{
		log_error("blob_copy: buffer exhausted");
		return -1;
	}

	bsz = blob_read_size(b);
	if (bsz < (blob_t) sizeof (blob_t) || bsz > size)
	{
		log_error("blob_copy: buffer exhausted");
		return -1;
	}

	memcpy(buffer, b, (size_t) bsz);

	return 0;
}

blob_t *
blob_get_copy(blob_t *b)
{
        blob_t *copy;

        if (b == NULL || blob_read_size(b) < (blob_t) sizeof (blob_t))
        {
                return NULL;
        }

        copy = blob_create(blob_data(b), blob_data_size(b));
        if (copy == NULL)
        {
                log_error("blob_copy: blob_create failed");
        }

        return copy;
}


blob_t *
blob_scan(char *str)
{
	blob_t * b;
	void *buffer = NULL;
	int size;

	buffer = base64_dec_malloc(str, &size);
	if (buffer == NULL)
	{
		log_error("blob_scan: base64_dec_malloc failed");
		goto error;
	}

	b = blob_create(buffer, size);
	if (b == NULL)
	{
		log_error("blob_scan: blob_create failed");
		goto error;
	}

	free(buffer);

	return b;

error:

	if (buffer)
	{
		free(buffer);
	}

	return NULL;
}

int
blob_dump(char *buffer, int size, blob_t *b)
{
	blob_t dsize;

	if (buffer == NULL || b == NULL || *b < (blob_t) sizeof (blob_t))
	{
		return -1;
	}

	dsize = blob_data_size(b);
	if (dsize > INT_MAX)
	{
		return -1;
	}

	return base64_encode(buffer, size, blob_data(b), (int) dsize);
}

int
blob_compare(blob_t *left, blob_t *right)
{
	if (left == NULL && right == NULL)
	{
		return 0;
	}
	if (left == NULL)
	{
		return -1;
	}
	if (right == NULL)
	{
		return 1;
	}

	if (*left < *right)
	{
		return -1;
	}

	if (*left > *right)
	{
		return 1;
	}

	if (*left < (blob_t) sizeof (blob_t))
	{
		return 0;
	}

	return memcmp(left, right, (size_t) *left);
}

#ifdef DEBUG

void
blob_test(int n)
{
	char buffer[64];
	char str[] = "hello world";
	blob_t *b;

	// blob_init
	TEST_ASSERT(blob_init(buffer, sizeof buffer, str, strlen(str) + 1) == 0);
	b = (blob_t *) buffer;
	TEST_ASSERT(*b == strlen(str) + 1 + sizeof (blob_t));
	TEST_ASSERT(*b == blob_data_size(b) + sizeof (blob_t));
	TEST_ASSERT(strcmp(blob_data(b), str) == 0);

	// blob_create
	b = blob_create(str, strlen(str) + 1);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(*b == strlen(str) + 1 + sizeof (blob_t));
	TEST_ASSERT(blob_compare(b, (blob_t *) buffer) == 0);
	TEST_ASSERT(memcmp(b, buffer, *b) == 0);
	free(b);

	// blob_get_copy
	b = blob_get_copy((blob_t *) buffer);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(*b == strlen(str) + 1 + sizeof (blob_t));
	TEST_ASSERT(blob_compare(b, (blob_t *) buffer) == 0);
	TEST_ASSERT(memcmp(b, buffer, *b) == 0);

	// blob_copy
	TEST_ASSERT(blob_copy(buffer, sizeof buffer, b) == 0);
	free(b);
	b = (blob_t *) buffer;
	TEST_ASSERT(*b == strlen(str) + 1 + sizeof (blob_t));
	TEST_ASSERT(memcmp(b, buffer, *b) == 0);

	// blob_dump
	b = blob_create(str, strlen(str) + 1);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(blob_dump(buffer, sizeof buffer, b) > 0);
	free(b);

	// blob_scan
	b = blob_scan(buffer);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(*b == strlen(str) + 1 + sizeof (blob_t));
	TEST_ASSERT(strcmp(blob_data(b), str) == 0);
	free(b);

	// Empty 0-byte blob round-trip
	b = blob_create("", 0);
	TEST_ASSERT(b != NULL);
	TEST_ASSERT(*b == (blob_t) sizeof (blob_t));
	TEST_ASSERT(blob_data_size(b) == 0);
	TEST_ASSERT(blob_dump(buffer, sizeof buffer, b) == 0);
	TEST_ASSERT(buffer[0] == '\0');
	free(b);

	// Unequal comparisons & error bounds
	{
		blob_t *b1 = blob_create("aaa", 3);
		blob_t *b2 = blob_create("aab", 3);
		blob_t *b3 = blob_create("aaaa", 4);
		TEST_ASSERT(b1 != NULL && b2 != NULL && b3 != NULL);
		TEST_ASSERT(blob_compare(b1, b2) < 0);
		TEST_ASSERT(blob_compare(b2, b1) > 0);
		TEST_ASSERT(blob_compare(b1, b3) < 0);
		TEST_ASSERT(blob_compare(b3, b1) > 0);
		TEST_ASSERT(blob_copy(buffer, 2, b1) == -1);
		TEST_ASSERT(blob_dump(buffer, 2, b1) == -1);
		free(b1);
		free(b2);
		free(b3);
	}

	TEST_ASSERT(blob_init(buffer, sizeof buffer, str, -1) == -1);
	TEST_ASSERT(blob_init(buffer, 4, str, 10) == -1);
	TEST_ASSERT(blob_create(NULL, 10) == NULL);
	TEST_ASSERT(blob_create(str, -1) == NULL);

	return;
}

#endif
