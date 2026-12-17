%{

#include <limits.h>
#include <stdio.h>
#include "mopher.h"

int acl_lex(void);

static void
acl_error(const char *msg)
{
	acl_parser_error("%s", msg);
}

static long
acl_scale_int(long val, long mult)
{
	if (val > LONG_MAX / mult || val < LONG_MIN / mult)
		acl_parser_error("integer overflow");
	return val * mult;
}

%}

%union {
	char			 c;
	char			*str;
	long			 i;
	double			 d;
	struct sockaddr_storage *ss;
	exp_t 			*exp;
	acl_action_t		*aa;
	acl_reply_t		*ar;
	greylist_t		*gl;
	acl_log_t		*al;
	msgmod_t		*mm;
	msgmod_mod_t		mm_m;
	msgmod_target_t		mm_t;
}

%token <str>	ID STRING VARIABLE
%token <i>	INTEGER
%token <d>	FLOAT
%token <ss>	ADDR
%token CONTINUE XREJECT DISCARD ACCEPT
%token TEMPFAIL GREYLIST VISA DEADLINE DELAY ATTEMPTS TARPIT SET LOG LEVEL 
%token EQ NE LE GE AND OR DEFINE ADD HEADER VALUE INSERT CHANGE INDEX FROM
%token ESMTP RCPT JUMP CALL BODY DELETE REPLY XCODE MSG IS_NULL PIPE IS_SET NR
%token IN IS XNULL XRETURN

%type <str>	jump call
%type <i>	number
%type <exp>	exp function symbol constant set tarpit pipe variable
%type <aa>	action terminal
%type <ar>	reply
%type <gl>	greylist
%type <al>	log
%type <mm>	msgmod
%type <mm_m>	mod
%type <mm_t>	target

%left ','
%right '?' ':'
%left OR
%left AND
%left EQ NE LE GE '<' '>' IN '~' NR IS
%right '='
%left '+' '-'
%left '*' '/' '%'
%right '!'

%%

statements	: statements statement
		| statement
		;

statement	: ID exp action		{ acl_append($1, $2, $3); }
		| ID action		{ acl_append($1, NULL, $2); }
		| DEFINE ID exp		{ exp_define($2, $3); }
		;

action		: terminal
		| terminal reply	{ $$ = acl_action_reply($1, $2); }
		;

terminal	: CONTINUE		{ $$ = acl_action(ACL_CONTINUE, NULL); }
		| XREJECT		{ $$ = acl_action(ACL_REJECT, NULL); }
		| DISCARD		{ $$ = acl_action(ACL_DISCARD, NULL); }
		| ACCEPT		{ $$ = acl_action(ACL_ACCEPT, NULL); }
		| TEMPFAIL		{ $$ = acl_action(ACL_TEMPFAIL, NULL); }
		| XNULL			{ $$ = acl_action(ACL_NONE, NULL); }
		| XRETURN		{ $$ = acl_action(ACL_RETURN, NULL); }
		| greylist		{ $$ = acl_action(ACL_GREYLIST, $1); }
		| tarpit		{ $$ = acl_action(ACL_TARPIT, $1); }
		| log			{ $$ = acl_action(ACL_LOG, $1); }
		| set			{ $$ = acl_action(ACL_SET, $1); }
		| msgmod		{ $$ = acl_action(ACL_MOD, $1); }
		| jump			{ $$ = acl_action(ACL_JUMP, $1); }
		| call			{ $$ = acl_action(ACL_CALL, $1); }
		| pipe			{ $$ = acl_action(ACL_PIPE, $1); }
		;


reply		: REPLY exp MSG exp
					{ $$ = acl_reply($2, NULL, $4); }
		| REPLY exp XCODE exp MSG exp
					{ $$ = acl_reply($2, $4, $6); }
		;


greylist	: greylist VISA exp	{ $$ = greylist_visa($1, $3); }
		| greylist DEADLINE exp	{ $$ = greylist_deadline($1, $3); }
		| greylist DELAY exp	{ $$ = greylist_delay($1, $3); }
		| greylist ATTEMPTS exp	{ $$ = greylist_attempts($1, $3); }
		| GREYLIST		{ $$ = greylist_create(); }
		;

tarpit		: TARPIT exp		{ $$ = $2; }
		;

set		: SET VARIABLE '=' exp
					{ $$ = exp_operation('=', exp_create(EX_VARIABLE, $2), $4); }
		;

jump		: JUMP ID		{ $$ = $2; }
call		: CALL ID		{ $$ = $2; }

log		: log LEVEL exp		{ $$ = acl_log_level($1, $3); }
		| LOG exp		{ $$ = acl_log_create($2); }
		;

pipe		: PIPE exp		{ $$ = $2; }
		;

msgmod		: mod target exp
					{ $$ = msgmod_create($1, $2, $3, NULL); }
		| mod target exp VALUE exp
					{ $$ = msgmod_create($1, $2, $3, $5, NULL); }
		| mod target exp VALUE exp INDEX exp
					{ $$ = msgmod_create($1, $2, $3, $5, $7, NULL); }
		| mod target exp ESMTP exp
					{ $$ = msgmod_create($1, $2, $3, $5, NULL); }
		;

mod		: ADD			{ $$ = MO_ADD; }
		| INSERT		{ $$ = MO_INS; }
		| CHANGE		{ $$ = MO_CHG; }
		| DELETE		{ $$ = MO_DEL; }
		;

target		: ID			{ $$ = msgmod_get_target($1); }
		;

exp		: '(' exp ')'		{ $$ = exp_parentheses($2); }
		| exp ',' exp		{ $$ = exp_list($1, $3); }
		| '!' exp		{ $$ = exp_operation('!', $2, NULL); }
		| exp '+' exp		{ $$ = exp_operation('+', $1, $3); }
		| exp '-' exp		{ $$ = exp_operation('-', $1, $3); }
		| exp '*' exp		{ $$ = exp_operation('*', $1, $3); }
		| exp '/' exp		{ $$ = exp_operation('/', $1, $3); }
		| exp '%' exp		{ $$ = exp_operation('%', $1, $3); }
		| exp '<' exp		{ $$ = exp_operation('<', $1, $3); }
		| exp '>' exp		{ $$ = exp_operation('>', $1, $3); }
		| exp '=' exp		{ $$ = exp_operation('=', $1, $3); }
		| exp EQ exp		{ $$ = exp_operation(EQ, $1, $3); }
		| exp NE exp		{ $$ = exp_operation(NE, $1, $3); }
		| exp GE exp		{ $$ = exp_operation(GE, $1, $3); }
		| exp LE exp		{ $$ = exp_operation(LE, $1, $3); }
		| exp AND exp		{ $$ = exp_operation(AND, $1, $3); }
		| exp OR exp		{ $$ = exp_operation(OR, $1, $3); }
		| exp IN exp		{ $$ = exp_operation(IN, $1, $3); }
		| exp IS XNULL		{ $$ = exp_operation(IS_NULL, $1, NULL); }
		| IS_SET symbol		{ $$ = exp_operation(IS_SET, $2, NULL); }
		| exp '~' exp		{ $$ = exp_operation('~', $1, $3); }
		| exp NR exp		{ $$ = exp_operation(NR, $1, $3); }
		| exp '?' exp ':' exp	{ $$ = exp_ternary_cond($1, $3, $5); }
		| variable
		| constant
		| symbol
		| function
		;

function	: ID '(' exp ')'	{ $$ = exp_function($1, $3); }
		| ID '(' ')'		{ $$ = exp_function($1, NULL); }
		;

symbol		: ID 			{ $$ = exp_symbol($1); }
		;

variable	: VARIABLE		{ $$ = exp_create(EX_VARIABLE, $1); }
		;

constant	: STRING		{ $$ = exp_constant(VT_STRING, $1, VF_REF); }
		| number		{ $$ = exp_constant(VT_INT, &$1, VF_COPY); }
		| FLOAT			{ $$ = exp_constant(VT_FLOAT, &$1, VF_COPY); }
		| ADDR			{ $$ = exp_constant(VT_ADDR, $1, VF_REF); }
		;

number		: INTEGER 's'		{ $$ = $1; }
		| INTEGER 'm'		{ $$ = acl_scale_int($1, 60L); }
		| INTEGER 'h'		{ $$ = acl_scale_int($1, 3600L); }
		| INTEGER 'd'		{ $$ = acl_scale_int($1, 86400L); }
		| INTEGER 'B'		{ $$ = $1; }
		| INTEGER 'K'		{ $$ = acl_scale_int($1, 1024L); }
		| INTEGER 'M'		{ $$ = acl_scale_int($1, 1024L * 1024L); }
		| INTEGER 'G'		{ $$ = acl_scale_int($1, 1024L * 1024L * 1024L); }
		| INTEGER
		;
