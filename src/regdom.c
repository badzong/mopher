#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <idn2.h>

#include <mopher.h>

#define REGDOM_BUCKETS 16384
#define BUFLEN 1024


static char *regdom_rules_buffer;
static sht_t regdom_ht;


void
regdom_clear (void)
{
	sht_clear(&regdom_ht);
	return;
}


regdom_rule_t *
regdom_rule_create(char *name, int wildcard, int exception)
{
	regdom_rule_t *rule;

	rule = (regdom_rule_t *) malloc(sizeof (regdom_rule_t));
	if (rule == NULL)
	{
		log_die(EX_SOFTWARE, "regdom_rule_create: malloc failed");
	}

	rule->r_name = strdup(name);
	if (rule->r_name == NULL)
	{
		log_die(EX_SOFTWARE, "regdom_rule_create: malloc failed");
	}

	rule->r_wildcard = wildcard;
	rule->r_exception = exception;

	return rule;
}

void
regdom_rule_destroy(regdom_rule_t *rule)
{
	free(rule->r_name);
	free(rule);
	return;
}

int
regdom_has_nonascii(char *name)
{
	unsigned char *p;

	if (name == NULL)
	{
		return 0;
	}

	// Check if a translation to punycode is neccessary.
	for (p = (unsigned char *) name; *p; ++p)
	{
		if (*p > 127)
		{
			return 1;
		}
	}

	return 0;
}

int
regdom_idna(char *buffer, int size, char *input)
{
	char *ascii = NULL;
	size_t len;
	int r;

	if (buffer == NULL || size <= 0 || input == NULL)
	{
		return -1;
	}

	buffer[0] = 0;

	// Fast path for pure ASCII domains
	if (!regdom_has_nonascii(input))
	{
		len = strlen(input);
		if (len >= (size_t) size)
		{
			log_error("regdom_idna: buffer exhausted");
			return -1;
		}
		memcpy(buffer, input, len + 1);
		util_tolower(buffer);
		return 0;
	}

	// IDNA2008 / UTS #46 non-transitional conversion via libidn2
	r = idn2_to_ascii_8z(input, &ascii, IDN2_NONTRANSITIONAL | IDN2_NFC_INPUT);
	if (r != IDN2_OK)
	{
		// Fallback without TR46 STD3 rules for non-standard PSL labels
		r = idn2_to_ascii_8z(input, &ascii, IDN2_NO_TR46 | IDN2_NFC_INPUT);
	}
	if (r != IDN2_OK || ascii == NULL)
	{
		log_error("regdom_idna: idn2_to_ascii_8z: %s", idn2_strerror(r));
		return -1;
	}

	len = strlen(ascii);
	if (len >= (size_t) size)
	{
		idn2_free(ascii);
		log_error("regdom_idna: buffer exhausted");
		return -1;
	}

	memcpy(buffer, ascii, len + 1);
	idn2_free(ascii);

	return 0;
}


void
regdom_load_rules (char *path)
{
	int n, wildcard, exception;
	char *p, *name;
	char *saveptr = NULL;
	char puny[BUFLEN];
	regdom_rule_t *rule;

	n = util_file(path, &regdom_rules_buffer);
	if (n <= 0)
	{
		log_die(EX_SOFTWARE, "regdom_load_rules: failed to load rules "
			"from \"%s\"", path);
	}

	log_debug("regdom: %s: %d bytes\n", path, n);

	name = strtok_r(regdom_rules_buffer, "\n", &saveptr);
	n = 0;
	while (name != NULL)
	{
		// Strip comments
		p = strstr(name, "//");
		if (p != NULL)
		{
			*p = 0;
		}

		// Strip trailing spaces
		{
			size_t nlen = strlen(name);
			while (nlen > 0 && isspace((unsigned char) name[nlen - 1]))
			{
				name[--nlen] = 0;
			}
		}

		// Skip empty lines
		if (name[0] == '\0')
		{
			name = strtok_r(NULL, "\n", &saveptr);
			continue;
		}

		wildcard = 0;
		exception = 0;

		// Wildcard rule
		if (*name == '*')
		{
			++name;
			// Make the point optional
			if (*name == '.')
			{
				++name;
			}
			wildcard = 1;
		}

		// Exception rule
		if (*name == '!')
		{
			++name;
			exception = 1;
		}

		// Convert to lowercase
		if (!regdom_has_nonascii(name))
		{
			util_tolower(name);
		}

		// Add rule to regdom_ht
		rule = regdom_rule_create(name, wildcard, exception);
		if (sht_insert(&regdom_ht, rule->r_name, rule))
		{
			log_die(EX_SOFTWARE, "regdom_load_rules: sht_insert "
				" failed");
		}

		// UTF-8 rules also need punycode
		if (regdom_has_nonascii(name))
		{
			if (regdom_idna(puny, sizeof puny, name) != 0)
			{
				log_die(EX_SOFTWARE, "regdom_load_rules: regdom_idna failed");
			}

			// Add punycode rule to regdom_ht
			rule = regdom_rule_create(puny, wildcard, exception);
			if (sht_insert(&regdom_ht, rule->r_name, rule))
			{
				log_die(EX_SOFTWARE, "regdom_load_rules: sht_insert "
					" failed");
			}
		}

		++n;
		name = strtok_r(NULL, "\n", &saveptr);
	}

	log_debug("regdom: loaded %d rules", n);
	free(regdom_rules_buffer);
	regdom_rules_buffer = NULL;
}

void
regdom_init (void)
{
	if(sht_init(&regdom_ht, REGDOM_BUCKETS, (void *) regdom_rule_destroy))
	{
		log_die(EX_SOFTWARE, "regdom_init: sht_init failed");
	}

	regdom_load_rules(defs_regdom_rules);

	return;
}

char*
regdom (char* name)
{
	regdom_rule_t* r;
	char* prev = NULL;
	char* curr = NULL;
	char* next = name;

	if (name == NULL)
	{
		return NULL;
	}

	if (*name == '.')
	{
		return NULL;
	}

	do {
		for (; *next == '.'; ++next);
		if ((r = sht_lookup(&regdom_ht, next)))
		{
			if (r->r_exception)
			{
				return next;
			}
			if (r->r_wildcard)
			{
				return prev;
			}
			break;
		}
		prev = curr;
		curr = next;
	} while ((next = strchr(next, '.')));

	if (curr && !strchr(curr, '.'))
	{
		return prev;
	}
	return curr;
}

int
regdom_punycode (char *buffer, int size, char* name)
{
	char puny[BUFLEN];
	char *result;
	int len = 0;

	if (buffer == NULL || size <= 0)
	{
		return -1;
	}

	// Set buffer to zero-length string for safety
	buffer[0] = 0;

	if (name == NULL || name[0] == '.')
	{
		return 0;
	}

	// Get punycode copy
	if (regdom_idna(puny, sizeof puny, name))
	{
		log_error("regdom: regdom_idna failed");
		return -1;
	}

	result = regdom(puny);
	if (result == NULL)
	{
		return 0;
	}
	
	len = strlen(result);
	if (len >= size)
	{
		log_error("regdom: buffer exhausted");
		return -1;
	}

	strcpy(buffer, result);

	return len;
}


#ifdef DEBUG

struct regdom_test_case {
	char *rtc_test;
	char *rtc_exp;
	int   rtc_last;
};

int
regdom_test_init(void)
{
	regdom_init();
	return 0;
}

void
regdom_test(int n)
{
	struct regdom_test_case *rtc;
	struct regdom_test_case test_domains[] = {
#include "regdom_test.c"
		{NULL, NULL, 1}
	};
	char *test, *exp, *got, *dup;

	for (rtc = test_domains; !rtc->rtc_last; ++rtc)
	{
		test = rtc->rtc_test;
		exp = rtc->rtc_exp;

		if (test == NULL)
		{
			dup = NULL;
		}
		else
		{
			dup = strdup(test);
			if (!regdom_has_nonascii(dup))
			{
				util_tolower(dup);
			}
		}

		got = regdom(dup);

		exp = exp ? exp: "NULL";
		got = got ? got: "NULL";

		TEST_ASSERT(strcmp(got, exp) == 0);

		if (dup != NULL)
		{
			free(dup);
		}
	}

	// Test regdom_idna and regdom_punycode
	{
		char buf[256];

		TEST_ASSERT(regdom_idna(buf, sizeof buf, "Example.COM") == 0);
		TEST_ASSERT(strcmp(buf, "example.com") == 0);

		TEST_ASSERT(regdom_punycode(buf, sizeof buf, "sub.Example.ORG") > 0);
		TEST_ASSERT(strcmp(buf, "example.org") == 0);

		TEST_ASSERT(regdom_idna(buf, 4, "example.com") == -1);
		TEST_ASSERT(regdom_idna(NULL, sizeof buf, "example.com") == -1);
		TEST_ASSERT(regdom_idna(buf, sizeof buf, NULL) == -1);

		TEST_ASSERT(regdom_punycode(buf, sizeof buf, "sub.example.co.uk") > 0);
		TEST_ASSERT(strcmp(buf, "example.co.uk") == 0);

		TEST_ASSERT(regdom_punycode(buf, sizeof buf, ".example.com") == 0);
		TEST_ASSERT(regdom_punycode(buf, sizeof buf, NULL) == 0);
		TEST_ASSERT(regdom_punycode(buf, 4, "sub.example.com") == -1);

		// IDNA2008 tests via libidn2 (including ß which differs from IDNA2003!)
		TEST_ASSERT(regdom_idna(buf, sizeof buf, "m\xc3\xbcnchen.de") == 0);
		TEST_ASSERT(strcmp(buf, "xn--mnchen-3ya.de") == 0);
		TEST_ASSERT(regdom_punycode(buf, sizeof buf, "mail.m\xc3\xbcnchen.de") > 0);
		TEST_ASSERT(strcmp(buf, "xn--mnchen-3ya.de") == 0);
		TEST_ASSERT(regdom_idna(buf, sizeof buf, "stra\xc3\x9f" "e.de") == 0);
		TEST_ASSERT(strcmp(buf, "xn--strae-oqa.de") == 0);
	}

	return;
}
#endif
