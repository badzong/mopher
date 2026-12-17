#include <config.h>

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>

#include <mopher.h>

#define BUFLEN 1024

static void
parser_file_destroy(void *ptr)
{
	parser_file_t *pf = (parser_file_t *) ptr;
	if (pf == NULL)
	{
		return;
	}
	if (pf->pf_stream != NULL)
	{
		fclose(pf->pf_stream);
		pf->pf_stream = NULL;
	}
	free(pf);
}

static parser_file_t *
parser_file_create(const char *path)
{
	parser_file_t *pf;

	pf = (parser_file_t *) calloc(1, sizeof(parser_file_t));
	if (pf == NULL)
	{
		log_sys_die(EX_OSERR, "parser_file: calloc");
	}

	snprintf(pf->pf_path, sizeof pf->pf_path, "%s", path ? path : "");

	pf->pf_filename = strrchr(pf->pf_path, '/');
	if (pf->pf_filename == NULL)
	{
		pf->pf_filename = pf->pf_path;
	}
	else
	{
		++pf->pf_filename;
	}

	pf->pf_line = 1;

	return pf;
}

static void
parser_init(parser_t *p)
{
	ll_init(&p->p_stack);
	ll_init(&p->p_files);

	return;
}

void
parser_clear(parser_t *p)
{
	if (p == NULL)
	{
		return;
	}

	ll_clear(&p->p_stack, NULL);
	ll_clear(&p->p_files, parser_file_destroy);

	return;
}


void
parser_stack(parser_t *p, void *yy_buffer, const char *path)
{
	parser_file_t *pf_current;
	parser_file_t *pf_new;

	// Save buffer to current file
	pf_current = parser_current_file(p);
	if (pf_current)
	{
		pf_current->pf_yy_buffer = yy_buffer;
	}

	if (p->p_stack.ll_size >= PARSER_MAXSTACK)
	{
		log_die(EX_SOFTWARE, "parser_stack: %s: exceeded maximum include stack size %d",
			path, PARSER_MAXSTACK);
	}

	pf_new = parser_file_create(path);
	if (pf_new == NULL)
	{
		log_die(EX_SOFTWARE, "parser_stack: parser_file create failed");
	}

	if (LL_PUSH(&p->p_files, pf_new) == -1 || LL_PUSH(&p->p_stack, pf_new) == -1)
	{
		log_die(EX_SOFTWARE, "parser_stack: LL_PUSH failed");
	}

	return;
}

void
parser_set_stream(parser_t *p, FILE *stream)
{
	parser_file_t *pf = parser_current_file(p);
	if (pf != NULL)
	{
		pf->pf_stream = stream;
	}
}

int
parser_pop(parser_t *p)
{
	parser_file_t *pf = LL_POP(&p->p_stack);
	if (pf != NULL && pf->pf_stream != NULL)
	{
		fclose(pf->pf_stream);
		pf->pf_stream = NULL;
	}

	return (int) p->p_stack.ll_size;
}

parser_file_t *
parser_current_file(parser_t *p)
{
	if (p == NULL)
	{
		return NULL;
	}

	// The stack is not empty
	if (p->p_stack.ll_size > 0)
	{
		return LL_HEAD(&p->p_stack);
	}

	// Last file has been popped so the stack is empty.
	if (p->p_files.ll_size > 0)
	{
		return LL_TAIL(&p->p_files);
	}

	// Initializing stack and files are empty
	return NULL;
}

void
parser_next_line(parser_t *p)
{
	parser_file_t *pf = parser_current_file(p);
	if (pf != NULL)
	{
		++pf->pf_line;
	}

	return;
}

int
parser_current_line(parser_t *p)
{
	parser_file_t *pf = parser_current_file(p);
	return pf ? pf->pf_line : 0;
}

char *
parser_current_filename(parser_t *p)
{
	parser_file_t *pf = parser_current_file(p);
	return pf ? pf->pf_filename : "(unknown)";
}

char *
parser_current_path(parser_t *p)
{
	parser_file_t *pf = parser_current_file(p);
	return pf ? pf->pf_path : "(unknown)";
}


void *
parser_current_yy_buffer(parser_t *p)
{
	parser_file_t *pf = parser_current_file(p);
	return pf ? pf->pf_yy_buffer : NULL;
}

void
parser_error(parser_t *p, const char *fmt, ...)
{
	va_list ap;
	char buffer[BUFLEN];

	va_start(ap, fmt);
	vsnprintf(buffer, sizeof buffer, fmt, ap);
	va_end(ap);

	log_die(EX_CONFIG, "%s on line %d: %s\n", parser_current_path(p),
		parser_current_line(p), buffer);
}

int
parser_parse_int(const char *token, long *out)
{
	char *endptr = NULL;
	long val, mult = 1;

	if (token == NULL || out == NULL || *token == '\0')
	{
		return -1;
	}

	errno = 0;
	val = strtol(token, &endptr, 10);
	if (errno != 0 || endptr == token)
	{
		return -1;
	}

	if (*endptr != '\0')
	{
		if (endptr[1] != '\0')
		{
			return -1;
		}
		switch (*endptr)
		{
		case 's': mult = 1L; break;
		case 'm': mult = 60L; break;
		case 'h': mult = 3600L; break;
		case 'd': mult = 86400L; break;
		case 'B': mult = 1L; break;
		case 'K': mult = 1024L; break;
		case 'M': mult = 1024L * 1024L; break;
		case 'G': mult = 1024L * 1024L * 1024L; break;
		default:
			return -1;
		}
	}

	if (val > LONG_MAX / mult || val < LONG_MIN / mult)
	{
		return -1;
	}

	*out = val * mult;
	return 0;
}

int
parser_tok_int(int r, long *i, const char *token)
{
	if (parser_parse_int(token, i) != 0)
	{
		log_die(EX_CONFIG, "parser_tok_int: invalid integer '%s'", token);
	}

	return r;
}

int
parser_tok_float(int r, double *d, const char *token)
{
	char *endptr = NULL;
	errno = 0;
	*d = strtod(token, &endptr);
	if (errno != 0 || endptr == token || *endptr != '\0')
	{
		log_die(EX_CONFIG, "parser_tok_float: invalid float '%s'", token);
	}

	return r;
}

int
parser_tok_addr(int r, struct sockaddr_storage **ss, const char *token)
{
	*ss = util_strtoaddr((char *) token);
	if (*ss == NULL)
	{
		log_die(EX_SOFTWARE, "parser_tok_addr: util_strtoaddr failed");
	}

	return r;
}

int
parser_tok_encstr(int r, char **str, const char *token)
{
	*str = util_strdupenc((char *) token, "\"\"");
	if (*str == NULL)
	{
		log_die(EX_SOFTWARE,
		    "parser_tok_encstr: util_strdupenc failed");
	}

	return r;
}

int
parser_tok_str(int r, char **str, const char *token)
{
	*str = strdup(token);
	if (*str == NULL)
	{
		log_sys_die(EX_OSERR, "parser_tok_str: strdup");
	}

	return r;
}

void
parser(parser_t *p, const char *path, int open_file, FILE **input, int (*parser_callback) (void))
{
	struct stat fs;
	FILE *fp = NULL;

	if (open_file)
	{
		if ((fp = fopen(path, "r")) == NULL)
		{
			log_sys_die(EX_CONFIG, "parser: fopen '%s'", path);
		}

		if (fstat(fileno(fp), &fs) == -1)
		{
			fclose(fp);
			log_sys_die(EX_CONFIG, "%s", path);
		}

		if (fs.st_size == 0)
		{
			fclose(fp);
			log_die(EX_CONFIG, "parser: '%s' is empty", path);
		}

		*input = fp;
	}

	parser_init(p);
	parser_stack(p, NULL, path);

	if (parser_callback())
	{
		if (fp != NULL)
		{
			fclose(fp);
		}
		log_die(EX_SOFTWARE, "parser: supplied parser callback failed");
	}

	if (fp != NULL)
	{
		fclose(fp);
		*input = NULL;
	}

	return;
}
