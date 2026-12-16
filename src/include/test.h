#ifndef _TEST_H_
#define _TEST_H_

#include <pthread.h>

extern int test_tests;

struct test_handler
{
	char *th_name;
	int  (*th_init)(void);
	void (*th_test)(int n);
	void (*th_clear)(void);
};
typedef struct test_handler test_handler_t;

struct test_data
{
	int             td_number;
	pthread_t      *td_thread;
	test_handler_t *td_handler;
};
typedef struct test_data test_data_t;

void test_assert(char *file, int line, int cond, char *str);
int test_in_argv(test_handler_t *handler, int optind, int argc, char *argv[]);
void test_threads(int threads, test_handler_t *handler);
void test_run(int optind, int argc, char **argv);

void msgbuf_test(int n);
void smtp_proto_test(int n);
int  tls_test_init(void);
void tls_test(int n);
void tls_test_clear(void);
void proxy_test(int n);

#define STRINGIFY(x) #x
#define TEST_ASSERT(c) test_assert(__FILE__, __LINE__, c, STRINGIFY(c))

#endif /* _TEST_H_ */
