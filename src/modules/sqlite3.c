#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <stdio.h>
#include <sqlite3.h>

#include <mopher.h>

#define BUFLEN 4096

static dbt_driver_t dbt_driver;


static int
mopher_sqlite3_exec(sqlite3 *db, sqlite3_stmt **stmt, char *cmd, int *tuples, int *affected)
{
	*stmt = NULL;
	*tuples = 0;
	*affected = 0;

	if (sqlite3_prepare_v2(db, cmd, -1, stmt, NULL) != SQLITE_OK)
	{
		log_error("mopher_sqlite3_exec: %s", sqlite3_errmsg(db));
		goto error;
	}

	switch(sqlite3_step(*stmt))
	{
	case SQLITE_DONE:
		*tuples = 0;
		break;

	case SQLITE_ROW:
		// Value unknown but needs to be true for sql.c
		*tuples = 1;
		break;

	default:
		log_error("mopher_sqlite3_exec: %s", sqlite3_errmsg(db));
		goto error;
	}

	*affected = sqlite3_changes(db);

	return 0;

error:
	if (*stmt != NULL)
	{
		sqlite3_finalize(*stmt);
		*stmt = NULL;
	}

	return -1;
}

static void
mopher_sqlite3_free_result(void *res)
{
	if (res != NULL)
	{
		sqlite3_finalize((sqlite3_stmt *) res);
	}
}

static sqlite3_stmt *
mopher_sqlite3_get_row(sqlite3 *db, sqlite3_stmt *stmt, int nrow)
{
	if (stmt == NULL)
	{
		return NULL;
	}

	// The first row has been stepped in mopher_sqlite3_exec!
	// sqlite3_data_count(stmt) > 0 iff sqlite3_step returned SQLITE_ROW.
	if (nrow == 0)
	{
		return sqlite3_data_count(stmt) > 0 ? stmt : NULL;
	}

	switch(sqlite3_step(stmt))
	{
	case SQLITE_DONE:
		return NULL;

	case SQLITE_ROW:
		return stmt;

	default:
		break;
	}

	log_error("mopher_sqlite3_get_row: %s", sqlite3_errmsg(db));
	return NULL;
}

static char *
mopher_sqlite3_get_value(sqlite3 *conn, sqlite3_stmt *stmt, int nrow, int field)
{
	(void) conn;
	(void) nrow;
	return (char *) sqlite3_column_text(stmt, field);
}

static int
mopher_sqlite3_open(dbt_t *dbt)
{
	sqlite3 *db = NULL;
	int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
		SQLITE_OPEN_NOMUTEX | SQLITE_OPEN_PRIVATECACHE;

	if (dbt->dbt_path == NULL)
	{
		log_error("mopher_sqlite3_open: %s: path is NULL", dbt->dbt_name);
		return -1;
	}

	if (sqlite3_open_v2(dbt->dbt_path, &db, flags, NULL))
	{
		log_error("mopher_sqlite3_open: %s: %s", dbt->dbt_name,
			db ? sqlite3_errmsg(db) : "out of memory");
		goto error;
	}

	sqlite3_busy_timeout(db, 5000);
	sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
		NULL, NULL, NULL);

	log_debug("mopher_sqlite3_open: %s: connection ok", dbt->dbt_name);

	dbt->dbt_handle = db;

	return 0;

error:
	if (db != NULL)
	{
		sqlite3_close_v2(db);
	}

	return -1;
}

static int
mopher_sqlite3_esc_identifier(sqlite3 *conn, char *buffer, int size, char *str)
{
	(void) conn;
	return util_quote(buffer, size, str, "\"");
}

static int
mopher_sqlite3_esc_value(sqlite3 *conn, char *buffer, int size, char *str)
{
	const char *p;
	int n;

	(void) conn;

	if (buffer == NULL || str == NULL || size < 3)
	{
		return -1;
	}

	buffer[0] = '\'';
	for (n = 1, p = str; *p; ++p)
	{
		if (*p == '\'')
		{
			if (n + 3 >= size)
			{
				log_error("mopher_sqlite3_esc_value: buffer exhausted");
				return -1;
			}
			buffer[n++] = '\'';
			buffer[n++] = '\'';
		}
		else
		{
			if (n + 2 >= size)
			{
				log_error("mopher_sqlite3_esc_value: buffer exhausted");
				return -1;
			}
			buffer[n++] = *p;
		}
	}

	buffer[n] = '\'';
	buffer[n + 1] = 0;

	return 0;
}

static int
mopher_sqlite3_table_exists(sqlite3 *conn, char *table)
{
	sqlite3_stmt *stmt = NULL;
	int exists = 0;
	static const char sql[] =
		"SELECT name FROM sqlite_master WHERE type='table' AND name=?;";

	if (sqlite3_prepare_v2(conn, sql, -1, &stmt, NULL) != SQLITE_OK)
	{
		log_die(EX_SOFTWARE, "mopher_sqlite3_table_exists: %s", sqlite3_errmsg(conn));
	}

	if (sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC) != SQLITE_OK)
	{
		sqlite3_finalize(stmt);
		log_die(EX_SOFTWARE, "mopher_sqlite3_table_exists: %s", sqlite3_errmsg(conn));
	}

	switch (sqlite3_step(stmt))
	{
	case SQLITE_ROW:
		exists = 1;
		break;
	case SQLITE_DONE:
		exists = 0;
		break;
	default:
		sqlite3_finalize(stmt);
		log_die(EX_SOFTWARE, "mopher_sqlite3_table_exists: %s", sqlite3_errmsg(conn));
	}

	sqlite3_finalize(stmt);

	return exists;
}

static void
mopher_sqlite3_close(dbt_t *dbt)
{
	if (dbt->dbt_handle)
	{
		if (sqlite3_close_v2(dbt->dbt_handle) != SQLITE_OK)
		{
			log_error("mopher_sqlite3_close: %s",
				sqlite3_errmsg(dbt->dbt_handle));
		}
	}

	dbt->dbt_handle = NULL;

	return;
}

MOPHER_MODULE_EXPORT int
mopher_sqlite3_init(void)
{
	dbt_driver.dd_name    = "sqlite3";
	dbt_driver.dd_open    = (dbt_db_open_t) mopher_sqlite3_open;
	dbt_driver.dd_close   = (dbt_db_close_t) mopher_sqlite3_close;
	dbt_driver.dd_flags   = DBT_LOCK;

	// SQL driver
	dbt_driver.dd_use_sql                = 1;
	dbt_driver.dd_sql.sql_t_int          = "INTEGER";
	dbt_driver.dd_sql.sql_t_float        = "REAL";
	dbt_driver.dd_sql.sql_t_string       = "TEXT";
	dbt_driver.dd_sql.sql_t_text         = "TEXT";
	dbt_driver.dd_sql.sql_t_addr         = "TEXT";
	dbt_driver.dd_sql.sql_esc_identifier = (sql_escape_t) mopher_sqlite3_esc_identifier;
	dbt_driver.dd_sql.sql_esc_value      = (sql_escape_t) mopher_sqlite3_esc_value;
	dbt_driver.dd_sql.sql_exec           = (sql_exec_t) mopher_sqlite3_exec;
	dbt_driver.dd_sql.sql_table_exists   = (sql_table_exists_t) mopher_sqlite3_table_exists;
	dbt_driver.dd_sql.sql_free_result    = mopher_sqlite3_free_result;
	dbt_driver.dd_sql.sql_get_row        = (sql_get_row_t) mopher_sqlite3_get_row;
	dbt_driver.dd_sql.sql_get_value      = (sql_get_value_t) mopher_sqlite3_get_value;

	dbt_driver_register(&dbt_driver);

	return 0;
}
