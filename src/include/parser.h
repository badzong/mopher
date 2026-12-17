#ifndef MOPHER_PARSER_H
#define MOPHER_PARSER_H

#include <sys/types.h>
#include <stdio.h>

#define PARSER_PATHLEN 1024
#define PARSER_MAXSTACK 10

typedef struct parser {
	ll_t	p_stack;
	ll_t	p_files;
} parser_t;

typedef struct parser_file {
	int	 pf_line;
	char	 pf_path[PARSER_PATHLEN];
	char	*pf_filename;
	void	*pf_yy_buffer;
	FILE	*pf_stream;
} parser_file_t;


/*
 * Prototypes
 */

void parser_clear(parser_t *p);
void parser_stack(parser_t *p, void *yy_buffer, const char *path);
void parser_set_stream(parser_t *p, FILE *stream);
int parser_pop(parser_t *p);
parser_file_t * parser_current_file(parser_t *p);
void parser_next_line(parser_t *p);
int parser_current_line(parser_t *p);
char * parser_current_filename(parser_t *p);
char * parser_current_path(parser_t *p);
void * parser_current_yy_buffer(parser_t *p);
void parser_error(parser_t *p, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
	__attribute__((format(printf, 2, 3), noreturn))
#endif
	;
int parser_parse_int(const char *token, long *out);
int parser_tok_int(int r, long *i, const char *token);
int parser_tok_float(int r, double *d, const char *token);
int parser_tok_addr(int r, struct sockaddr_storage **ss, const char *token);
int parser_tok_encstr(int r, char **str, const char *token);
int parser_tok_str(int r, char **str, const char *token);
void parser(parser_t *p, const char *path, int open_file, FILE ** input, int (*parser_callback) (void));

#endif /* MOPHER_PARSER_H */
