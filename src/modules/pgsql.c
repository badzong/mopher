#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <postgresql/libpq-fe.h>

#include <mopher.h>

#define BUFLEN 4096


static dbt_driver_t dbt_driver;


static int
pgsql_exec(PGconn *conn, PGresult **result, char *cmd, int *tuples, int *affected)
{
	*result = NULL;
	*tuples = 0;
	*affected = 0;

	*result = PQexec(conn, cmd);
	switch (PQresultStatus(*result))
	{
	case PGRES_COMMAND_OK:
		*affected = atoi(PQcmdTuples(*result));
		break;

	case PGRES_TUPLES_OK:
		*tuples = PQntuples(*result);
		break;
	default:
		log_error("pgsql_exec: %s", PQerrorMessage(conn));
		goto error;
	}

	log_debug("pgsql_exec: %s: OK", cmd);

	return 0;

error:
	if (*result != NULL)
	{
		PQclear(*result);
		*result = NULL;
	}

	return -1;
}

static PGresult *
pgsql_get_row(PGconn *conn, PGresult *result, int row)
{
	if (PQntuples(result) <= row)
	{
		return NULL;
	}

	return result;
}

static char *
pgsql_get_value(PGconn *conn, PGresult *result, int row, int field)
{
	if (PQgetisnull(result, row, field))
	{
		return NULL;
	}

	return PQgetvalue(result, row, field);
}

static int
pgsql_open(dbt_t *dbt)
{
	PGconn *conn = NULL;
	const char *keywords[8];
	const char *values[8];
	char portbuf[32];
	int idx = 0;

	if (dbt->dbt_host != NULL)
	{
		keywords[idx] = "host";
		values[idx] = dbt->dbt_host;
		++idx;
	}

	if (dbt->dbt_port > 0)
	{
		snprintf(portbuf, sizeof portbuf, "%ld", dbt->dbt_port);
		keywords[idx] = "port";
		values[idx] = portbuf;
		++idx;
	}

	if (dbt->dbt_user != NULL)
	{
		keywords[idx] = "user";
		values[idx] = dbt->dbt_user;
		++idx;
	}

	if (dbt->dbt_pass != NULL)
	{
		keywords[idx] = "password";
		values[idx] = dbt->dbt_pass;
		++idx;
	}

	if (dbt->dbt_database != NULL)
	{
		keywords[idx] = "dbname";
		values[idx] = dbt->dbt_database;
		++idx;
	}

	keywords[idx] = NULL;
	values[idx] = NULL;

	log_debug("pgsql_open: connecting to database \"%s\"",
		dbt->dbt_database ? dbt->dbt_database : "");

	conn = PQconnectdbParams(keywords, values, 0);
	if (PQstatus(conn) != CONNECTION_OK)
	{
		log_error("pgsql_open: %s: %s", dbt->dbt_name,
			PQerrorMessage(conn));
		goto error;
	}

	log_debug("pgsql_open: %s: connection ok", dbt->dbt_name);

	dbt->dbt_handle = conn;

	return 0;

error:
	if (conn != NULL)
	{
		PQfinish(conn);
	}

	return -1;
}

static int
pgsql_esc_identifier(PGconn *conn, char *buffer, int size, char *str)
{
	char *esc = NULL;
	size_t len;
	int r = -1;

	if (str == NULL || buffer == NULL || size <= 0)
	{
		return -1;
	}

	esc = PQescapeIdentifier(conn, str, strlen(str));
	if (esc == NULL)
	{
		log_error("pgsql_escape_identifier: PQescapeIdentifier for '%s' failed", str);
		goto exit;
	}

	len = strlen(esc);
	if (len >= (size_t) size)
	{
		log_error("pgsql_escape_identifier: PQescapeIdentifier for '%s' failed: buffer exhausted", str);
		goto exit;
	}

	memcpy(buffer, esc, len + 1);

	// Success
	r = 0;

exit:
	if (esc)
	{
		PQfreemem(esc);
	}

	return r;
}

static int
pgsql_esc_value(PGconn *conn, char *buffer, int size, char *str)
{
	char *literal;
	size_t len;

	if (str == NULL || buffer == NULL || size <= 0)
	{
		return -1;
	}

	literal = PQescapeLiteral(conn, str, strlen(str));
	if (literal == NULL)
	{
		log_error("pgsql_escape_value: PQescapeLiteral failed");
		return -1;
	}

	len = strlen(literal);
	if ((size_t) size <= len)
	{
		PQfreemem(literal);
		log_error("pgsql_escape_value: Buffer exhausted");
		return -1;
	}

	memcpy(buffer, literal, len + 1);
	PQfreemem(literal);

	return 0;
}

static int
pgsql_table_exists(PGconn *conn, char *table)
{
	PGresult *res;
	const char *params[1];
	int tuples;

	params[0] = table;
	res = PQexecParams(conn,
		"SELECT c.relname FROM pg_catalog.pg_class c "
		"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
		"WHERE n.nspname = 'public' AND c.relname = $1",
		1, NULL, params, NULL, NULL, 0);
	if (res == NULL || PQresultStatus(res) != PGRES_TUPLES_OK)
	{
		if (res)
		{
			PQclear(res);
		}
		log_die(EX_SOFTWARE, "pgsql_table_exists: PQexecParams failed: %s",
			PQerrorMessage(conn));
	}

	tuples = PQntuples(res);
	PQclear(res);

	return tuples;
}

static void
pgsql_close(dbt_t *dbt)
{
	if (dbt->dbt_handle)
	{
		PQfinish(dbt->dbt_handle);
	}

	dbt->dbt_handle = NULL;

	return;
}

MOPHER_MODULE_EXPORT int
mopher_pgsql_init(void)
{
	dbt_driver.dd_name    = "postgresql";
	dbt_driver.dd_open    = (dbt_db_open_t) pgsql_open;
	dbt_driver.dd_close   = (dbt_db_close_t) pgsql_close;
	dbt_driver.dd_flags	= DBT_LOCK;

	// SQL driver
	dbt_driver.dd_use_sql                = 1;
	dbt_driver.dd_sql.sql_t_int          = "BIGINT";
	dbt_driver.dd_sql.sql_t_float        = "NUMERIC(12,2)";
	dbt_driver.dd_sql.sql_t_string       = "TEXT";
	dbt_driver.dd_sql.sql_t_text         = "TEXT";
	dbt_driver.dd_sql.sql_t_addr         = "INET";
	dbt_driver.dd_sql.sql_esc_identifier = (sql_escape_t) pgsql_esc_identifier;
	dbt_driver.dd_sql.sql_esc_value      = (sql_escape_t) pgsql_esc_value;
	dbt_driver.dd_sql.sql_exec           = (sql_exec_t) pgsql_exec;
	dbt_driver.dd_sql.sql_table_exists   = (sql_table_exists_t) pgsql_table_exists;
	dbt_driver.dd_sql.sql_free_result    = (sql_free_result_t) PQclear;
	dbt_driver.dd_sql.sql_get_row        = (sql_get_row_t) pgsql_get_row;
	dbt_driver.dd_sql.sql_get_value      = (sql_get_value_t) pgsql_get_value;

	dbt_driver_register(&dbt_driver);

	return 0;
}
