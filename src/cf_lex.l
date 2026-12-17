%option nomain
%option noyywrap
%option nounput
%option noinput

include		include
id		[a-zA-Z][a-zA-Z0-9_-]+
integer		[+-]?[0-9]+[smhdBKMG]?
float		[+-]?[0-9]+\.[0-9]+
string		\"[^\"]*\"
ip4		[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}
ip6		[0-9a-fA-F:]{1,34}:[0-9a-fA-F]{1,4}
tt		[,=(){}\[\]]

comment		#.*$

%x incl

%{

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "mopher.h"
#include "cf_yacc.h"

%}
%%

{include}	BEGIN(incl);

{integer}	{
			VAR_INT_T i;
			var_t *v;

			if (parser_parse_int(cf_text, &i) != 0) {
				cf_parser_error("invalid integer '%s'", cf_text);
			}
			if ((v = var_create(VT_INT, NULL, &i, VF_COPYDATA))
			    == NULL) {
				log_die(EX_CONFIG, "cf_lex.l: var_create failed");
			}

			cf_lval.v = v;
			return SCALAR;
		}

{float}		{
			VAR_FLOAT_T f;
			var_t *v;

			f = atof(cf_text);
			if ((v = var_create(VT_FLOAT, NULL, &f, VF_COPYDATA))
			    == NULL) {
				log_die(EX_CONFIG, "cf_lex.l: var_create failed");
			}

			cf_lval.v = v;
			return SCALAR;
		}

{string}	{
			char *str;
			var_t *v;

			if((str = util_strdupenc(cf_text, "\"\"")) == NULL) {
				log_die(EX_CONFIG, "cf_lex.l: util_strdupenc failed");
			}

			if ((v = var_create(VT_STRING, NULL, str, VF_REF))
			    == NULL) {
				log_die(EX_CONFIG, "cf_lex.l: var_create failed");
			}

			cf_lval.v = v;
			return SCALAR;
		}

{ip4}		|
{ip6}		{
			struct sockaddr_storage *ss;
			var_t *v;

			if((ss = util_strtoaddr(cf_text)) == NULL) {
				log_die(EX_CONFIG, "cf_lex.l: util_strtoaddr failed");
			}

			if ((v = var_create(VT_ADDR, NULL, ss, VF_REF))
			    == NULL) {
				log_die(EX_CONFIG, "cf_lex.l: var_create failed");
			}

			cf_lval.v = v;
			return SCALAR;
		}

{id}		{
			if((cf_lval.str = strdup(cf_text)) == NULL) {
				log_sys_die(EX_CONFIG, "cf_lex.l: strdup");
			}

			return ID;
		}

{tt}		return yytext[0];
{comment}	;
[ \t\r]		;
\n		parser_next_line(&cf_parser);

.		cf_parser_error("unknown token '%s'", yytext);

<incl>[ \t]*	/* eat the whitespace */
<incl>[^ \t\r\n]+	{ /* got the include file name */
	FILE *inc = fopen(yytext, "r");
	if (!inc)
	{
		cf_parser_error("Failed to open %s: %s", yytext, strerror(errno));
	}

	parser_stack(&cf_parser, YY_CURRENT_BUFFER, yytext);
	parser_set_stream(&cf_parser, inc);
	yy_switch_to_buffer(yy_create_buffer(inc, YY_BUF_SIZE));
	BEGIN(INITIAL);
}

<<EOF>> {
	if (parser_pop(&cf_parser) == 0)
	{
		yylex_destroy();
		yyterminate();
	}
	else
	{
		yy_delete_buffer(YY_CURRENT_BUFFER);
		yy_switch_to_buffer(parser_current_yy_buffer(&cf_parser));
	}
}

%%
