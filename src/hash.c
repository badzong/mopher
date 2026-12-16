#include <config.h>

#include <stdint.h>

#include <hash.h>

hash_t
hash_one_at_a_time(char *key, uint32_t len)
{
	const unsigned char *p = (const unsigned char *) key;
	uint32_t hash;
	uint32_t i;

	for (hash = 0, i = 0; i < len; ++i) {
		hash += p[i];
		hash += (hash << 10);
		hash ^= (hash >> 6);
	}

	hash += (hash << 3);
	hash ^= (hash >> 11);
	hash += (hash << 15);

	return hash;
}

hash_t
hash_djb(void *key, uint32_t len)
{
	unsigned char *p = key;
	unsigned long h = 0;
	unsigned long i;

	for (i = 0; i < len; i++)
		h = 33 * h + p[i];

	return h;
}

hash_t
hash_test(void *key, uint32_t len)
{
	unsigned char *p = key;
	unsigned long h = 0;
	unsigned long i;

	for (i = 0; i < len; i++)
		h += p[i];

	return h;
}

hash_t
hash_chain(void *key, uint32_t len)
{
	return hash_test(key, len) % 5;
}

#ifdef DEBUG
#include <stdio.h>
#include <string.h>
#include <test.h>

void
hash_unit_test(int n)
{
	char key1[64];
	char key2[64];
	unsigned char bin1[] = {0x00, 0x80, 0xff, 0x01};
	unsigned char bin2[] = {0x00, 0x80, 0xfe, 0x01};
	hash_t h1, h2;

	snprintf(key1, sizeof key1, "mopher-key-%d", n);
	snprintf(key2, sizeof key2, "mopher-key-%d-other", n);

	// Deterministic
	h1 = hash_one_at_a_time(key1, (uint32_t) strlen(key1));
	h2 = hash_one_at_a_time(key1, (uint32_t) strlen(key1));
	TEST_ASSERT(h1 == h2);

	// Distinct keys
	TEST_ASSERT(h1 != hash_one_at_a_time(key2, (uint32_t) strlen(key2)));

	// Empty key
	TEST_ASSERT(hash_one_at_a_time("", 0) == 0);

	// High-bit / embedded NUL bytes (regression test for signed-char UB)
	TEST_ASSERT(hash_one_at_a_time((char *) bin1, sizeof bin1) ==
		    hash_one_at_a_time((char *) bin1, sizeof bin1));
	TEST_ASSERT(hash_one_at_a_time((char *) bin1, sizeof bin1) !=
		    hash_one_at_a_time((char *) bin2, sizeof bin2));

	// Other hash helpers
	TEST_ASSERT(hash_djb(key1, (uint32_t) strlen(key1)) ==
		    hash_djb(key1, (uint32_t) strlen(key1)));
	TEST_ASSERT(hash_djb(key1, (uint32_t) strlen(key1)) !=
		    hash_djb(key2, (uint32_t) strlen(key2)));
	TEST_ASSERT(hash_chain(key1, (uint32_t) strlen(key1)) < 5);
}
#endif
