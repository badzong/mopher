AC_PREREQ([2.64])
AC_INIT(m4_esyscmd([printf %s ${DIST:-unnamed}]),
  m4_esyscmd([printf %s ${VERSION:-0.0.0}]))

AC_CONFIG_SRCDIR([src])
AC_CONFIG_HEADERS([config.h])

# Checks for programs.
AC_USE_SYSTEM_EXTENSIONS
AC_PROG_YACC
AC_PROG_CC
AC_PROG_LEX([noyywrap])
AC_PROG_MAKE_SET
AC_PATH_PROG([PKG_CONFIG], [pkg-config])


# check for install
AC_PATH_PROG([INSTALL], [install])
if test -z "$INSTALL"
then
  AC_MSG_WARN([install not found.])
fi

# check for sed
AC_PATH_PROG([SED], [sed])
if test -z "$SED"
then
  AC_MSG_WARN([sed not found.])
fi

# check for rmdir
AC_PATH_PROG([RMDIR], [rmdir])
if test -z "$RMDIR"
then
  AC_MSG_WARN([rmdir not found.])
fi

# check for rm
AC_PATH_PROG([RM], [rm])
if test -z "$RM"
then
  AC_MSG_WARN([rm not found.])
fi

# check for ld
AC_PATH_PROG([LD], [ld])
if test -z "$LD"
then
  AC_MSG_WARN([ld not found.])
fi

# check for test
AC_PATH_PROG([TEST], [test])
if test -z "$TEST"
then
  AC_MSG_WARN([test not found.])
fi

# Checks prerequisites

AC_CHECK_LIB([pthread], [pthread_create],
	[LIBS="$LIBS -lpthread"],
	[AC_MSG_ERROR([libpthread not found. Make sure your system has libpthread])]
)

AC_CHECK_LIB([milter], [smfi_setconn],
	[LIBS="$LIBS -lmilter"],
	[AC_MSG_ERROR([libmilter not found. Make sure your system has libmilter])]
)

# Check for libidn2 (IDNA2008 / RFC 5890-5895)
if test -n "$PKG_CONFIG" && "$PKG_CONFIG" --exists libidn2
then
  CFLAGS="$CFLAGS `"$PKG_CONFIG" --cflags libidn2`"
  LIBS="$LIBS `"$PKG_CONFIG" --libs libidn2`"
else
  AC_CHECK_LIB([idn2], [idn2_to_ascii_8z],
    [LIBS="$LIBS -lidn2"],
    [AC_MSG_ERROR([libidn2 not found. Make sure your system has libidn2])]
  )
fi

AC_CHECK_FUNCS([dlopen dlsym dlerror dlclose],
  [],
  AC_CHECK_LIB([dl], [dlopen],
    [ LIBS="$LIBS -ldl" ],
    AC_MSG_ERROR([libc has no dlopen and libdl was not found.])
  )
)

# Check for DNS resolver library (needed for SPF, DKIM, DMARC, ARC)
AC_SEARCH_LIBS([__res_nquery], [resolv], [],
  [AC_SEARCH_LIBS([res_nquery], [resolv], [],
    [AC_CHECK_LIB([resolv], [ns_initparse], [LIBS="$LIBS -lresolv"])])])
AC_SEARCH_LIBS([ns_initparse], [resolv])

# Check for OpenSSL libcrypto (needed for DKIM and ARC)
AC_ARG_WITH([openssl], AS_HELP_STRING([--with-openssl], [build with OpenSSL for DKIM and ARC support]))
AC_CHECK_LIB([crypto], [EVP_DigestVerifyInit], [have_crypto="yes"], [have_crypto="no"])
AC_CHECK_HEADERS([openssl/evp.h], [have_evp_h="yes"], [have_evp_h="no"])

if test "$have_crypto" = "yes" -a "$have_evp_h" = "yes"
then
  have_openssl="yes"
else
  have_openssl="no"
fi

AS_IF(
  [test -z "$with_openssl"], [with_openssl="$have_openssl"],
  [test "$with_openssl" = "yes" -a "$have_openssl" = "no"],
    AC_MSG_FAILURE([OpenSSL libcrypto failed (--without-openssl to disable DKIM/ARC)])
)

if test "$with_openssl" = "yes"
then
  LIBS="$LIBS -lcrypto"
  AC_DEFINE([WITH_OPENSSL])
  MOD_DKIM="dkim.so"
  MOD_ARC="arc.so"
  AC_SUBST([MOD_DKIM])
  AC_SUBST([MOD_ARC])
  AC_DEFINE([WITH_MOD_DKIM])
  AC_DEFINE([WITH_MOD_ARC])
fi

# Check for BerkeleyDB support
AC_ARG_WITH([bdb], AS_HELP_STRING([--with-bdb], [build with BerkeleyDB support]))

have_bdb=no
BDB_DB185_H=
BDB_LIBS=

# db 1.85, included in libc
AC_CHECK_FUNCS(dbopen, [AC_CHECK_HEADERS([db.h], [have_bdb=yes])])

# db 1.85 compatibility mode
if test "$have_bdb" = "no"
then
  AC_CHECK_LIB(db, __db185_open, [AC_CHECK_HEADERS(db_185.h,
    [have_bdb=yes; BDB_LIBS='-ldb'; BDB_DB185_H='-DBDB_DB185_H'])])
fi

AS_IF(
  [test -z "$with_bdb"], [with_bdb="$have_bdb"],
  [test "$with_bdb" = "yes" -a "$have_bdb" = "no"],
    AC_MSG_FAILURE([libdb failed (--without-bdb to disable)])
)

if test "$with_bdb" = "yes"
then
  MOD_DB_BDB="bdb.so"
  AC_SUBST([MOD_DB_BDB])
  AC_SUBST([BDB_LIBS])
  AC_SUBST([BDB_DB185_H])
  AC_DEFINE([WITH_MOD_BDB])
fi


# Check for SQLite3 support
AC_ARG_WITH([sqlite3], AS_HELP_STRING([--with-sqlite3], [build with SQLite3 support]))
AC_CHECK_LIB([sqlite3], [sqlite3_open], [have_sqlite3="yes"], [have_sqlite3="no"])

AS_IF(
  [test -z "$with_sqlite3"], [with_sqlite3="$have_sqlite3"],
  [test "$with_sqlite3" = "yes" -a "$have_sqlite3" = "no"],
    AC_MSG_FAILURE([libsqlite3 failed (--without-sqlite3 to disable)])
)

if test "$with_sqlite3" = "yes"
then
  MOD_DB_SQLITE3="lite.so"
  AC_SUBST([MOD_DB_SQLITE3])
  AC_DEFINE([WITH_MOD_SQLITE3])
  MOD_LIBS="$MOD_LIBS -lsqlite3"
fi


# Check for PostgreSQL support
AC_ARG_WITH([postgresql], AS_HELP_STRING([--with-postgresql], [build with PostgreSQL support]))
AC_CHECK_LIB([pq], [PQexec], [have_pgsql="yes"], [have_pgsql="no"])

AS_IF(
  [test -z "$with_pgsql"], [with_pgsql="$have_pgsql"],
  [test "$with_pgsql" = "yes" -a "$have_pgsql" = "no"],
    AC_MSG_FAILURE([libpq failed (--without-postgresql to disable)])
)

if test "$with_pgsql" = "yes"
then
  MOD_DB_PGSQL="pgsql.so"
  AC_SUBST([MOD_DB_PGSQL])
  AC_DEFINE([WITH_MOD_PGSQL])
  MOD_LIBS="$MOD_LIBS -lpq"
fi


# Check for MySQL support
AC_ARG_WITH([mysql], AS_HELP_STRING([--with-mysql], [build with MySQL support]))
AC_CHECK_LIB([mysqlclient], [mysql_real_connect], [have_mysql="yes"], [have_mysql="no"])

AS_IF(
  [test -z "$with_mysql"], [with_mysql="$have_mysql"],
  [test "$with_mysql" = "yes" -a "$have_mysql" = "no"],
    AC_MSG_FAILURE([libmysqlclient failed (--without-mysql to disable)])
)

if test "$with_mysql" = "yes"
then
  MOD_DB_MYSQL="sakila.so"
  AC_SUBST([MOD_DB_MYSQL])
  AC_DEFINE([WITH_MOD_MYSQL])
  MOD_LIBS="$MOD_LIBS -lmysqlclient"
fi


# Check for MongoDB support
AC_ARG_WITH([mongodb], AS_HELP_STRING([--with-mongodb], [build with MongoDB support]))
have_mongodb=no
MONGOC_CFLAGS=
MONGOC_LIBS=
if test -n "$PKG_CONFIG" && "$PKG_CONFIG" --exists libmongoc-1.0
then
  have_mongodb=yes
  MONGOC_CFLAGS=`"$PKG_CONFIG" --cflags libmongoc-1.0`
  MONGOC_LIBS=`"$PKG_CONFIG" --libs libmongoc-1.0`
fi

AS_IF(
  [test -z "$with_mongodb"], [with_mongodb="$have_mongodb"],
  [test "$with_mongodb" = "yes" -a "$have_mongodb" = "no"],
    AC_MSG_FAILURE([libmongoc-1.0 failed (--without-mongodb to disable)])
)

if test "$with_mongodb" = "yes"
then
  MOD_DB_MONGODB="mongodb.so"
  AC_SUBST([MOD_DB_MONGODB])
  AC_SUBST([MONGOC_CFLAGS])
  AC_SUBST([MONGOC_LIBS])
  AC_DEFINE([WITH_MOD_MONGODB])
  MOD_LIBS="$MOD_LIBS $MONGOC_LIBS"
fi


# Built-in SPF and DMARC modules (RFC 7208 / RFC 7489, no external libspf2 required)
MOD_SPF="spf.so"
MOD_DMARC="dmarc.so"
AC_SUBST([MOD_SPF])
AC_SUBST([MOD_DMARC])
AC_DEFINE([WITH_MOD_SPF])
AC_DEFINE([WITH_MOD_DMARC])


# Check for GeoIP2 support (libmaxminddb)
AC_ARG_WITH([geoip], AS_HELP_STRING([--with-geoip], [build with GeoIP2 support (libmaxminddb)]))
have_geoip=no
MAXMINDDB_CFLAGS=
MAXMINDDB_LIBS=
if test -n "$PKG_CONFIG" && "$PKG_CONFIG" --exists libmaxminddb
then
  have_geoip=yes
  MAXMINDDB_CFLAGS=`"$PKG_CONFIG" --cflags libmaxminddb`
  MAXMINDDB_LIBS=`"$PKG_CONFIG" --libs libmaxminddb`
else
  AC_CHECK_LIB([maxminddb], [MMDB_open],
    [have_geoip="yes"; MAXMINDDB_LIBS="-lmaxminddb"],
    [have_geoip="no"])
fi

AS_IF(
  [test -z "$with_geoip"], [with_geoip="$have_geoip"],
  [test "$with_geoip" = "yes" -a "$have_geoip" = "no"],
    AC_MSG_FAILURE([libmaxminddb failed (--without-geoip to disable)])
)

if test "$with_geoip" = "yes"
then
  MOD_GEOIP="geoip.so"
  AC_SUBST([MOD_GEOIP])
  AC_SUBST([MAXMINDDB_CFLAGS])
  AC_SUBST([MAXMINDDB_LIBS])
  AC_DEFINE([WITH_MOD_GEOIP])
  AS_IF([test "$enable_dynamic" = "no"], [MOD_LIBS="$MOD_LIBS $MAXMINDDB_LIBS"])
fi


AC_SUBST([MOD_LIBS])

# So far no further checks

AC_CONFIG_FILES([
	config/Makefile
	make/mk.common
	man/Makefile
	src/Makefile
	src/modules/Makefile
])

AC_OUTPUT
