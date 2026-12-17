#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <mysql/mysql.h>

#include <mopher.h>

#define BUFLEN 4096

static dbt_driver_t dbt_driver;

static int
mopher_mysql_exec(MYSQL *conn, MYSQL_RES **result, char *cmd, int *tuples, int *affected)
{
	my_ulonglong aff;

	*result = NULL;
	*tuples = 0;
	*affected = 0;

	if (mysql_query(conn, cmd))
	{
		log_error("mopher_mysql_exec: %s", mysql_error(conn));
		goto error;
	}

	*result = mysql_store_result(conn);
	if (*result != NULL)
	{
		*tuples = (int) mysql_num_rows(*result);
	}
	else if (mysql_field_count(conn) != 0)
	{
		log_error("mopher_mysql_exec: mysql_store_result: %s", mysql_error(conn));
		goto error;
	}

	aff = mysql_affected_rows(conn);
	if (aff == (my_ulonglong) -1)
	{
		*affected = 0;
	}
	else
	{
		*affected = (int) aff;
	}

	return 0;

error:
	if (*result != NULL)
	{
		mysql_free_result(*result);
		*result = NULL;
	}

	return -1;
}

static int
mopher_mysql_open(dbt_t *dbt)
{
	MYSQL *conn = NULL;

	conn = mysql_init(NULL);
	if (conn == NULL)
	{
		log_error("mopher_mysql_open: mysql_init failed");
		goto error;
	}

	if(!mysql_real_connect(conn, dbt->dbt_host, dbt->dbt_user,
		dbt->dbt_pass, dbt->dbt_database, (unsigned int) dbt->dbt_port,
		dbt->dbt_path, CLIENT_FOUND_ROWS))
	{
		log_error("mopher_mysql_open: mysql_real_connect: %s",
			mysql_error(conn));
		goto error;
	}

	mysql_set_character_set(conn, "utf8mb4");

	dbt->dbt_handle = conn;

	return 0;

error:
	if (conn)
	{
		mysql_close(conn);
	}

	return -1;
}

static int
mopher_mysql_esc_identifier(MYSQL *conn, char *buffer, int size, char *str)
{
	int n;

	(void) conn;

	if (buffer == NULL || str == NULL || size <= 0)
	{
		return -1;
	}

	if (strchr(str, '`'))
	{
		log_error("mopher_mysql_esc_identifier: bad character ` in str");
		return -1;
	}

	n = snprintf(buffer, (size_t) size, "`%s`", str);
	if (n < 0 || n >= size)
	{
		log_error("mopher_mysql_esc_identifier: buffer exhausted");
		return -1;
	}

	return 0;
}

static int
mopher_mysql_esc_value(MYSQL *conn, char *buffer, int size, char *str)
{
	size_t slen;
	unsigned long esc_len;

	if (buffer == NULL || str == NULL || size < 3)
	{
		return -1;
	}

	slen = strlen(str);
	/* mysql_real_escape_string can expand up to 2 * slen + 1 bytes, plus 2 quotes */
	if (slen > ((size_t) size - 3) / 2)
	{
		log_error("mopher_mysql_esc_value: buffer exhausted");
		return -1;
	}

	buffer[0] = '\'';

	esc_len = mysql_real_escape_string(conn, buffer + 1, str, (unsigned long) slen);
	if (esc_len == (unsigned long) -1 || esc_len + 3 > (size_t) size)
	{
		log_error("mopher_mysql_esc_value: mysql_real_escape_string failed");
		return -1;
	}

	buffer[esc_len + 1] = '\'';
	buffer[esc_len + 2] = 0;

	return 0;
}

static int
mopher_mysql_table_exists(MYSQL *conn, char *table)
{
	MYSQL_RES *res = NULL;
	char escaped[BUFLEN];
	char query[BUFLEN];
	int tuples, affected;
	int n;

	if (mopher_mysql_esc_value(conn, escaped, sizeof escaped, table))
	{
		log_die(EX_SOFTWARE, "mopher_mysql_table_exists: mopher_mysql_esc_value failed");
	}

	n = snprintf(query, sizeof query,
		"SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES "
		"WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s", escaped);
	if (n < 0 || (size_t) n >= sizeof query)
	{
		log_die(EX_SOFTWARE, "mopher_mysql_table_exists: buffer exhausted");
	}

	// Execute query and clear result. If we have a tuple, the table exists.
	if (mopher_mysql_exec(conn, &res, query, &tuples, &affected))
	{
		log_die(EX_SOFTWARE, "mopher_mysql_table_exists: mopher_mysql_exec failed");
	}
	if (res)
	{
		mysql_free_result(res);
	}

	return tuples;
}

static MYSQL_ROW
mopher_mysql_get_row(MYSQL *conn, MYSQL_RES *result, int nrow)
{
	(void) conn;
	(void) nrow;
	return mysql_fetch_row(result);
}

static char *
mopher_mysql_get_value(MYSQL *conn, MYSQL_ROW row, int nrow, int field)
{
	(void) conn;
	(void) nrow;
	return row[field];
}

static void
mopher_mysql_close(dbt_t *dbt)
{
	if (dbt->dbt_handle)
	{
		mysql_close(dbt->dbt_handle);
	}

	dbt->dbt_handle = NULL;

	return;
}

MOPHER_MODULE_EXPORT int
mopher_mysql_init(void)
{
	dbt_driver.dd_name    = "mysql";
	dbt_driver.dd_open    = (dbt_db_open_t) mopher_mysql_open;
	dbt_driver.dd_close   = (dbt_db_close_t) mopher_mysql_close;
	dbt_driver.dd_flags   = DBT_LOCK;

	// SQL driver
	dbt_driver.dd_use_sql                = 1;
	dbt_driver.dd_sql.sql_t_int          = "BIGINT";
	dbt_driver.dd_sql.sql_t_float        = "DOUBLE";
	dbt_driver.dd_sql.sql_t_string       = "VARCHAR(255)";
	dbt_driver.dd_sql.sql_t_text         = "TEXT";
	dbt_driver.dd_sql.sql_t_addr         = "VARCHAR(46)";
	dbt_driver.dd_sql.sql_esc_identifier = (sql_escape_t) mopher_mysql_esc_identifier;
	dbt_driver.dd_sql.sql_esc_value      = (sql_escape_t) mopher_mysql_esc_value;
	dbt_driver.dd_sql.sql_exec           = (sql_exec_t) mopher_mysql_exec;
	dbt_driver.dd_sql.sql_table_exists   = (sql_table_exists_t) mopher_mysql_table_exists;
	dbt_driver.dd_sql.sql_free_result    = (sql_free_result_t) mysql_free_result;
	dbt_driver.dd_sql.sql_get_row        = (sql_get_row_t) mopher_mysql_get_row;
	dbt_driver.dd_sql.sql_get_value      = (sql_get_value_t) mopher_mysql_get_value;

	dbt_driver_register(&dbt_driver);

	return 0;
}
