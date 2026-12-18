# mopherd.conf(5)

*mopher 0.7.2 — December 17, 2026*

## NAME

**mopherd.conf** — the mopher daemon configuration file

## DESCRIPTION

The **mopherd.conf** file contains the default configuration used by [mopherd(8)](mopherd.8.md) and [mopherctl(8)](mopherctl.8.md) to set various parameters for mopher's core functionality and its modules. The list of all rules enforced by mopher can be found in [mopherd.acl(5)](mopherd.acl.5.md).

Comment lines in **mopherd.conf** start with the `#` character, empty lines are treated as comments. Configuration directives are key-value pairs and can span multiple lines. Both key and value allow for some structure in that a key may contain identifier or quoted-string indices and a value can be a list or a table containing other (comma-separated) key-value pairs:

```
key_a		 = "string"
key_b		 = -1.0

key_c[id_x]	 = 1000
key_c["example.org"] = "inet:10026@10.0.0.2"

key_d = {
	key_e	 = "/path/to/file",
	key_f	 = 200K,
	key_g	 = 12h,
	key_h	 = ::1
}
```

Each integer may have one of the following optional suffixes:

- s[econd]  
  multiply by 1
- m[inute]  
  multiply by 60
- h[our]  
  multiply by 3600
- d[ay]  
  multiply by 86400
- B[yte]  
  multiply by 1
- K[ibi]  
  multiply by 1024
- M[ebi]  
  multiply by 1048576
- G[ibi]  
  multiply by 1073741824

## GENERAL CONFIGURATION

The following directives control the general behaviour of mopher (default values are enclosed in parentheses):

- **acl_log_level** (6)  
  Syslog severity level (0-7, or `LOG_EMERG` through `LOG_DEBUG`) for messages logged by the *log* keyword in [mopherd.acl(5)](mopherd.acl.5.md).
- **acl_path** ("/etc/mopher/mopherd.acl")  
  Path to [mopherd.acl(5)](mopherd.acl.5.md).
- **control_socket** ("inet:44554@127.0.0.1")  
  Socket used by [mopherctl(8)](mopherctl.8.md) to control a running [mopherd(8)](mopherd.8.md) instance. Supported socket types are tcp (inet:port@address) and unix domain sockets (unix:/path/to/socket).
- **control_socket_permissions** (0660)  
  File system permissions of *control_socket*. Only applies to unix domain sockets.
- **foreground** (0)  
  Run in foreground, don't detach from the controlling terminal.
- **greylist_deadline** (1d)  
  Default maximal lifetime of a greylist item. Older items will be removed from the greylist. All *greylist* rules in [mopherd.acl(5)](mopherd.acl.5.md) without a *deadline* parameter will use this value.
- **greylist_visa** (30d)  
  Default maximal lifetime of a greylist visa item. Older visa items will be removed from the greylist. Greylist items are upgraded to visa items when both *delay* has elapsed and the required number of deferred *attempts* has been exceeded. Subsequent successful mail deliveries will renew any existing visa item (i.e. reset its remaining lifetime).
- **hostname** (`gethostname(3)`)  
  Default hostname used in self-references.
- **log_level** (6)  
  Syslog severity level (0-7, or `LOG_EMERG` through `LOG_DEBUG`) for messages logged by [mopherd(8)](mopherd.8.md). Overridden by the `-d` command-line option.
- **listen_socket** ("inet:2525@127.0.0.1")  
  Primary SMTP/STARTTLS listener socket (or list of sockets) for incoming mail connections. Supported socket types are tcp (inet:port@address) and unix domain sockets (unix:/path/to/socket).
- **smtps_socket** ("")  
  Optional implicit-TLS (SMTPS, e.g. port 465) listener socket (or list of sockets). Requires *tls_cert* and *tls_key*.
- **listen_backlog** (128)  
  TCP listen backlog passed to `listen(2)`.
- **smtp_banner** ("")  
  Custom SMTP 220 greeting text (defaults to "<hostname> ESMTP" when empty).
- **backend_socket** ("inet:10026@127.0.0.1")  
  Default receiving MTA socket (or list of sockets for round-robin failover) contacted lazily starting at the first allowed RCPT TO command.
- **backend_route[** "domain"]  
  Per-domain backend routing table overriding the default *backend_socket* and backend TLS/handoff settings. Keys match exact domains ("example.org") or wildcard parent suffixes (".example.org"). Values may be a socket URI, list of URIs, or a table containing *socket*, *tls*, *tls_ca*, *tls_sni*, *tls_verify*, *tls_min_version*, *tls_ciphers*, *xforward*, *proxy_protocol*, *timeout*, and *helo_name*.
- **tls_cert**, **tls_key**, **tls_ca**, **tls_ciphers**, **tls_min_version**, **tls_verify_client**, **tls_required**, **tls_handshake_timeout**  
  OpenSSL TLS termination parameters for STARTTLS on *listen_socket* and implicit TLS on *smtps_socket*. Defaults enforce "TLSv1.2" minimum with strong ciphers and a 30s handshake timeout; setting *tls_required = 1* rejects plaintext MAIL FROM with "530 5.7.0 Must issue a STARTTLS command first".
- **backend_tls** ("opportunistic")  
  Backend TLS mode: "none", "opportunistic", "starttls", or "implicit". Complemented by *backend_tls_verify* (1), *backend_tls_min_version* (TLSv1.2), *backend_tls_ciphers*, *backend_tls_ca*, *backend_tls_sni*, *backend_helo_name*, and *backend_max_reply_lines* (128).
- **backend_xforward** (0)  
  Send Postfix XFORWARD metadata to the receiving MTA when advertised.
- **backend_proxy_protocol** (0)  
  Send a HAProxy PROXY v1 header upon connecting to the receiving MTA.
- **message_memory_limit** (1048576)  
  Threshold in bytes above which an incoming message body spills from RAM to an unlinked temporary file in *spool_dir*.
- **message_max_size** (52428800)  
  Maximum accepted message size in bytes (50 MiB; also advertised via ESMTP SIZE).
- **header_max_size** (1048576)  
  Maximum total message header bytes (1 MiB).
- **max_connections** (512)  
  Maximum concurrent incoming SMTP worker threads.
- **max_connections_per_ip** (20)  
  Maximum concurrent connections permitted from a single remote IP address.
- **smtp_max_recipients** (100)  
  Maximum recipients per mail transaction (excess deferred with 452 4.5.3).
- **smtp_max_messages** (100)  
  Maximum mail transactions per client TCP connection (excess closed with 421).
- **smtp_max_errors** (20)  
  Maximum syntax/protocol errors per session before closing with 421.
- **smtp_max_headers** (500)  
  Maximum number of RFC 5322 headers permitted per message.
- **smtp_max_line_length** (8192)  
  Maximum accepted line length in commands and DATA.
- **smtp_require_helo** (1)  
  Require HELO or EHLO before MAIL FROM (503 5.5.1).
- **smtp_strict_envelope** (0)  
  When set to 1, require RFC 5321 angle brackets around MAIL FROM and RCPT TO paths.
- **smtp_pipelining**, **smtp_smtputf8**, **smtp_8bitmime** (1)  
  Toggle advertisement of the respective ESMTP extensions in EHLO.
- **strict_crlf** (1)  
  Reject bare CR and bare LF line endings to prevent SMTP smuggling.
- **rdns_lookup** (1)  
  Perform forward-confirmed reverse DNS (FCrDNS) lookups on connecting peers.
- **smtp_timeout** (60, smtp_data_timeout (120, smtp_session_timeout (600, backend_timeout (60))))  
  Client command, client DATA, total session wall-clock, and backend SMTP timeouts in seconds.
- **module_path** ("/usr/lib/mopher")  
  Path to loadable mopher modules. [mopherd(8)](mopherd.8.md) will load all available modules in *module_path* during startup (see [MODULE CONFIGURATION](#module-configuration)).
- **mopherd_user** ("mopher")  
  User ID of [mopherd(8)](mopherd.8.md) set during startup. All files and sockets will be created as *mopher_user*.
- **mopherd_group** ("mopher")  
  Group ID of [mopherd(8)](mopherd.8.md) set during startup. All files and sockets will be created as *mopher_group*.
- **connect_timeout** (10s, connect_retries (2))  
  TCP connection timeout and retry count for outbound backend and scanner connections.
- **daemon_name** ("mopherd")  
  Daemon name exposed via the *daemon_name* ACL symbol.
- **add_received_header** (1)  
  Prepend an RFC 5321 `Received` header to accepted messages forwarded to the receiving MTA.
- **spool_dir** ("/tmp")  
  Directory for unlinked temporary files when incoming message bodies exceed *message_memory_limit*.
- **thread_stack_size** (524288)  
  Per-connection worker thread stack size in bytes.
- **watchdog_stage_timeout** (0)  
  Optional per-stage watchdog timeout in seconds (0 disables the watchdog).
- **tarpit_progress_interval** (1s)  
  Polling interval in seconds used while tarpitting to check whether the sending peer has disconnected so the delay can abort promptly.
- **workdir_path** ("/")  
  Working directory of [mopherd(8)](mopherd.8.md) set during startup.

## TABLE CONFIGURATION

Mopher keeps its lists and state in generic tables. The following two tables are part of mopher's core functionality:

- **state**  
  Contains some [mopherd(8)](mopherd.8.md) state data. Currently, it consists of a strictly increasing integer, incremented by [mopherd(8)](mopherd.8.md) on each new connection and used as a distinct connection identifier in logs.
- **greylist**  
  Contains greylist and visa triplets (origin, sender and recipient combinations) and various metadata about them.

Defining a generic table also requires specifying its backend driver. Backend drivers will translate all requests to generic tables into requests as they are understood by that particular backend or library.

The two most common types of backend drivers require one of the following two configuration directives when, for example, configuring the *greylist* table:

```
# illustrative raw_db backend,
# implementing a whole RDBMS
table[greylist] = {
	driver		= "raw_db",
	path		= "/path/to/greylist.db"
}

# illustrative net_db backend,
# implementing socket access methods to a RDBMS
table[greylist] = {
	driver		= "net_db",
	host		= 127.0.0.1,
	database	= "mopher",
	table		= "greylist",
	user		= "mopher",
	pass		= "secret"
}
```

Currently available backend drivers are:

- **bdb** (Berkeley DB)  
  Embedded database for key/value data. Uses the legacy format/API (1.85) that in most distributions is either part of the standard C library or offered separately by one of the more recent db software-packages.
- **memdb** (Memory DB)  
  A simple hash table stored in main memory. Not persistent. If no backend driver was configured for a table, that table will use the *memdb* driver and therefore lose all its content as soon as [mopherd(8)](mopherd.8.md) shuts down.
- **mysql** (MySQL / MariaDB)  
  MySQL/MariaDB database management system.
- **pgsql** (PostgreSQL)  
  PostgreSQL database management system.
- **sqlite3** (SQLite3)  
  SQLite version 3 database management system.
- **mongodb** (MongoDB)  
  MongoDB document database backend.

*Note*: All backend drivers available in the mopher source distribution are usually compiled as loadable mopher modules.

## MODULE CONFIGURATION

Loadable mopher modules may extend mopher in mainly two ways: A Module may provide additional backend drivers for tables or additional symbols and functions that are made available to [mopherd(8)](mopherd.8.md) during its evaluation of [mopherd.acl(5)](mopherd.acl.5.md).

[mopherd(8)](mopherd.8.md) will load any module `mopher_`*m*`.so` in *module_path* if *modules[m]* is either unset or set to 1 and it will skip *m* if *modules[m]* is set to 0.

The following list only describes configuration directives for modules that require some configuration. See [mopherd.acl(5)](mopherd.acl.5.md) for additional information on usage and behaviour.

### ARC and Authentication-Results

*arc* validates incoming Authenticated Received Chains (RFC 8617), formats RFC 8601 `Authentication-Results` headers, and can optionally seal forwarded messages with a new ARC set.

The following directives control *arc*:

- **arc_allow_sha1** (1)  
  Allow legacy `rsa-sha1` signatures during ARC verification (1 to allow, 0 to reject).
- **arc_algorithm** ("rsa-sha256")  
  Signing algorithm for ARC sealing ("rsa-sha256 or "ed25519-sha256"").
- **arc_domain** (unset)  
  Signing domain (d=) for ARC sealing.
- **arc_key** (unset)  
  Path to PEM-encoded RSA or Ed25519 private key for ARC sealing.
- **arc_min_rsa_bits** (1024)  
  Minimum accepted RSA key size in bits.
- **arc_seal** (0)  
  Set to 1 to prepend a new ARC header set on accepted messages at EOM.
- **arc_selector** (unset)  
  Selector (s=) for ARC sealing.
- **arc_sign_headers** (unset)  
  Optional colon-separated header list for `ARC-Message-Signature`.
- **auth_results_header** (0)  
  Set to 1 to prepend an `Authentication-Results` header on accepted messages at EOM.
- **authserv_id** (hostname)  
  Authentication service identifier used in `Authentication-Results` and `ARC-Authentication-Results`.

### DKIM Verifier and Signer

*dkim* verifies `DKIM-Signature` headers (RFC 6376 / RFC 8463) and can optionally sign outbound messages.

The following directives control *dkim*:

- **dkim_algorithm** ("rsa-sha256")  
  Signing algorithm ("rsa-sha256 or "ed25519-sha256"").
- **dkim_allow_sha1** (1)  
  Allow legacy `rsa-sha1` signatures during verification (1 to allow, 0 to reject).
- **dkim_canonicalization** ("relaxed/relaxed")  
  Header/body canonicalization mode for signing.
- **dkim_domain** (unset)  
  Signing domain (d=) for outbound DKIM signing.
- **dkim_key** (unset)  
  Path to PEM-encoded RSA or Ed25519 private key for DKIM signing.
- **dkim_max_signatures** (10)  
  Maximum number of `DKIM-Signature` headers evaluated per message.
- **dkim_min_rsa_bits** (1024)  
  Minimum accepted RSA key size in bits.
- **dkim_selector** (unset)  
  Selector (s=) for outbound DKIM signing.
- **dkim_sign** (0)  
  Set to 1 to sign accepted messages at EOM using the scalar *dkim_domain*, *dkim_selector*, and *dkim_key* directives (also used as fallback if *dkim_sign_domain* is configured).
- **dkim_sign_domain[domain]** (unset)  
  Per-domain outbound DKIM signing table indexed by quoted domain name or `.wildcard` suffix (longest suffix wins; exact match takes precedence). Matched against the RFC 5322 `From` header domain (messages with multiple distinct From domains are not signed). Each entry is either a single signing profile table or a list of profile tables, allowing multiple signatures (such as RSA-SHA256 and Ed25519-SHA256) to be added to the same message:

  ```
  dkim_sign_ips  = ( "127.0.0.1", "10.0.0.0/8", "2001:db8::/32" )
  dkim_sign_ptrs = ( "mta1.example.org", ".outbound.example.org" )

  dkim_sign_domain["example.org"] = (
  	{ selector = "rsa2026", algorithm = "rsa-sha256",
  	  key = "/etc/mopher/dkim/example.org.rsa.key" },
  	{ selector = "ed2026", algorithm = "ed25519-sha256",
  	  key = "/etc/mopher/dkim/example.org.ed25519.key" }
  )
  dkim_sign_domain[".corp.example"] = {
  	selector  = "s1",
  	key       = "/etc/mopher/dkim/corp.key",
  	sign_ips  = ( "10.10.0.0/24" ),
  	sign_ptrs = ( ".relay.corp.example" )
  }
  ```

  Each profile requires *selector* and *key*, and accepts optional *algorithm*, *canonicalization*, *sign_headers*, *sign_ips*, *sign_ptrs*, and *domain* (defaults to the entry key without any leading dot). If a profile sets either *sign_ips* or *sign_ptrs*, that profile's sender MTA allowlist completely overrides the global *dkim_sign_ips* and *dkim_sign_ptrs* settings. Signing keys can be hot-reloaded via `SIGHUP` or `mopherctl reload`.
- **dkim_sign_headers** (unset)  
  Optional colon-separated list of headers to include in `h=`.
- **dkim_sign_ips** (loopback 127.0.0.0/8, ::1 if neither dkim_sign_ips nor dkim_sign_ptrs is set)  
  Restrict outbound DKIM signing to sending MTAs whose IP address matches one of the listed IPv4/IPv6 addresses or CIDR prefixes (single address/string or list). Prevents mopher from signing forged email submitted by unauthorized external MTAs. When neither *dkim_sign_ips* nor *dkim_sign_ptrs* is configured (globally or per profile), signing defaults safely to loopback senders only (127.0.0.0/8 and::1). When both *dkim_sign_ips* and *dkim_sign_ptrs* are configured, a sending MTA is authorized if it matches either list.
- **dkim_sign_ptrs** (unset)  
  Restrict outbound DKIM signing to sending MTAs whose DNS PTR record matches one of the listed exact hostnames (e.g. "mta1.example.org") or dot-prefixed domain suffixes (e.g. ".outbound.example.org"). A PTR record is accepted ONLY if forward-confirmed reverse DNS (FCrDNS) succeeds: the PTR hostname must resolve via forward DNS (A for IPv4, AAAA for IPv6) back to the exact connecting IP address. Forged, missing, or unresolvable PTR records are never authorized for signing.

### ClamAV Resolver

*clamav* submits messages to clamd and maps the evaluation results to [mopherd.acl(5)](mopherd.acl.5.md) symbols.

The following directives control the general behaviour of *clamav*:

- **clamav_socket** ("unix:/var/run/clamav/clamd.ctl")  
  Socket used by [mopherd(8)](mopherd.8.md) to check incoming messages for malware. See [mopherd.acl(5)](mopherd.acl.5.md) for fail-closed ACL rules when `clamd(8)` is unavailable.

### Relay and Penpal Counter

*counter* counts the amount of successfully delivered messages by an origin (address or domain) or penpal (origin, sender and recipient combination). Both counters are stored in tables and therefore require the selection of a backend driver:

```
table[counter_relay] = {
	driver		= "bdb",
	path		= "/path/to/relay.db"
}

table[counter_penpal] = {
	driver		= "bdb",
	path		= "/path/to/penpal.db"
}
```

The following directives control the general behaviour of *counter*:

- **counter_expire_low** (7d)  
  Default maximal lifetime of a counter item with a value less than *counter_threshold*.
- **counter_expire_high** (60d)  
  Default maximal lifetime of a counter item with a value greater than *counter_threshold*.
- **counter_threshold** (3)  
  See *counter_expire_low* and *counter_expire_high*.

### DNSBL Resolver

*dnsbl* maps DNSBL query results to [mopherd.acl(5)](mopherd.acl.5.md) symbols. Each black- or whitelist needs to be defined through the indexed keyword *dnsbl* before it can be used in [mopherd.acl(5)](mopherd.acl.5.md):

```
dnsbl[list_foo] = blacklist.foo.org
dnsbl[list_bar] = whitelist.bar.net
```

where the name of the index is the name of the symbol exported to [mopherd.acl(5)](mopherd.acl.5.md).

### Hitlists

*hitlist* defines configurable multi-key rate-limiting and tracking tables exported as ACL symbols:

```
hitlist[rcpt_burst] = {
	keys    = ( "envrcpt_addr" ),
	timeout = 60,
	extend  = 0
}
```

Supported fields are *keys* (list of ACL symbol/variable names), *create* (1), *update* (1), *count* (1), *sum* (optional integer symbol to accumulate instead of counting), *timeout* (0 = no expiration), *extend* (1), *cleanup* (1), *table*, *value_field*, and *expire_field*.

### GeoIP Location Resolver

*geoip* queries MaxMind GeoIP2 / GeoLite2 (.mmdb) databases via libmaxminddb and maps the resulting country names and ISO codes for both IPv4 and IPv6 addresses to [mopherd.acl(5)](mopherd.acl.5.md) symbols.

The following directives control the general behaviour of *geoip*:

- **geoip_database** ("/usr/share/GeoIP/GeoLite2-Country.mmdb")  
  Path to MaxMind GeoLite2/GeoIP2 Country (.mmdb) database file.

### Rspamd Content Scanner

*rspamd* submits complete messages and SMTP envelope/TLS metadata directly to Rspamd's HTTP/1.1 `/checkv2` endpoint over TCP or Unix socket and maps the JSON verdict to [mopherd.acl(5)](mopherd.acl.5.md) symbols.

The following directives control *rspamd*:

- **rspamd_socket** ("inet:11333@127.0.0.1")  
  Socket URI (or list of URIs for round-robin failover) for the Rspamd normal worker, e.g. "inet:11333@127.0.0.1" or "unix:/run/rspamd/rspamd.sock".
- **rspamd_password** ("")  
  Optional `Password` header value for authenticated Rspamd workers.
- **rspamd_timeout** (10)  
  Per-request send/receive timeout in seconds.

### SpamAssassin Resolver

*spamd* submits messages to SpamAssassin and maps the evaluation results to [mopherd.acl(5)](mopherd.acl.5.md) symbols.

The following directives control the general behaviour of *spamd*

- **spamd_socket** ("inet:783@127.0.0.1")  
  Socket used by [mopherd(8)](mopherd.8.md) to check incoming messages for their score and matching tests.

## EXAMPLES

The following example pairs mopher's built-in post-delivery reputation counters (*counter_relay*, *counter_origin*, *counter_domain*, *counter_penpal*) and domain-based greylisting with custom paired read/write *hitlist* dynamic tables stored in a single SQLite3 WAL database. Each custom table exposes a read-only `_seen` symbol (`create = 0, update = 0, count = 0`) for fast checks and a matching `_learn` or `_strike` symbol that updates the shared table only on clean delivery or abuse. See the matching ACL rules in [mopherd.acl(5)](mopherd.acl.5.md).

```
mopherd_user             = "mopher"
mopherd_group            = "mopher"
hostname                 = "mx.example.org"
control_socket           = "unix:/run/mopher/control.sock"
spool_dir                = "/var/spool/mopher"

listen_socket            = ( "inet:25@0.0.0.0", "inet:25@::" )
backend_socket           = "inet:10026@127.0.0.1"
backend_xforward         = 1
backend_tls              = "opportunistic"

tls_cert                 = "/etc/mopher/tls/fullchain.pem"
tls_key                  = "/etc/mopher/tls/privkey.pem"
tls_min_version          = "TLSv1.2"

strict_crlf              = 1
rdns_lookup              = 1
smtp_require_helo        = 1
message_max_size         = 50M
message_memory_limit     = 1M
max_connections          = 512
max_connections_per_ip   = 20
tarpit_progress_interval = 1s

authserv_id              = "mx.example.org"
auth_results_header      = 1

# Built-in counter and greylist retention
counter_threshold        = 3
counter_expire_low       = 7d
counter_expire_high      = 90d
greylist_deadline        = 1d
greylist_visa            = 30d
cleanup_interval         = 15m

# Scanners, GeoIP2, and DNSBLs
modules[geoip]           = 1
geoip_database           = "/usr/share/GeoIP/GeoLite2-Country.mmdb"
clamav_socket            = "unix:/run/clamav/clamd.ctl"
rspamd_socket            = "inet:11333@127.0.0.1"
rspamd_timeout           = 10

dnsbl[bl_spamhaus]       = "zen.spamhaus.org"
dnsbl[bl_spamcop]        = "bl.spamcop.net"
dnsbl[bl_barracuda]      = "b.barracudacentral.org"

# Persistent storage shared by state, greylist, counters, and hitlists
# (switch driver to "postgresql" or "mysql" for multi-MX clusters)
default_database = {
	driver = "sqlite3",
	path   = "/var/lib/mopher/mopher.db"
}

# 1. Per-recipient known sender countries (learned only on clean mail)
hitlist[rcpt_country_seen] = {
	keys         = ( "envrcpt_addr", "geoip_country_code" ),
	table        = "rcpt_country",
	value_field  = "hits",
	expire_field = "expire",
	create       = 0,
	update       = 0,
	count        = 0,
	cleanup      = 0
}
hitlist[rcpt_country_learn] = {
	keys         = ( "envrcpt_addr", "geoip_country_code" ),
	table        = "rcpt_country",
	value_field  = "hits",
	expire_field = "expire",
	create       = 1,
	update       = 1,
	count        = 1,
	timeout      = 180d,
	extend       = 1,
	cleanup      = 1
}

# 2. Per-recipient known sender domains
hitlist[rcpt_domain_seen] = {
	keys         = ( "envrcpt_addr", "envfrom_domain" ),
	table        = "rcpt_domain",
	value_field  = "hits",
	expire_field = "expire",
	create       = 0,
	update       = 0,
	count        = 0,
	cleanup      = 0
}
hitlist[rcpt_domain_learn] = {
	keys         = ( "envrcpt_addr", "envfrom_domain" ),
	table        = "rcpt_domain",
	value_field  = "hits",
	expire_field = "expire",
	create       = 1,
	update       = 1,
	count        = 1,
	timeout      = 180d,
	extend       = 1,
	cleanup      = 1
}

# 3. Per-recipient known DKIM signing domains (handles VERP bounce senders)
hitlist[rcpt_dkim_seen] = {
	keys         = ( "envrcpt_addr", "dkim_domain" ),
	table        = "rcpt_dkim",
	value_field  = "hits",
	expire_field = "expire",
	create       = 0,
	update       = 0,
	count        = 0,
	cleanup      = 0
}
hitlist[rcpt_dkim_learn] = {
	keys         = ( "envrcpt_addr", "dkim_domain" ),
	table        = "rcpt_dkim",
	value_field  = "hits",
	expire_field = "expire",
	create       = 1,
	update       = 1,
	count        = 1,
	timeout      = 180d,
	extend       = 1,
	cleanup      = 1
}

# 4. Dynamic offender strike memory (24h sliding penalty)
hitlist[offender_ip_seen] = {
	keys         = ( "hostaddr_str" ),
	table        = "offender_ip",
	value_field  = "strikes",
	expire_field = "expire",
	create       = 0,
	update       = 0,
	count        = 0,
	cleanup      = 0
}
hitlist[offender_ip_strike] = {
	keys         = ( "hostaddr_str" ),
	table        = "offender_ip",
	value_field  = "strikes",
	expire_field = "expire",
	create       = 1,
	update       = 1,
	count        = 1,
	timeout      = 24h,
	extend       = 1,
	cleanup      = 1
}
hitlist[offender_origin_seen] = {
	keys         = ( "origin" ),
	table        = "offender_origin",
	value_field  = "strikes",
	expire_field = "expire",
	create       = 0,
	update       = 0,
	count        = 0,
	cleanup      = 0
}
hitlist[offender_origin_strike] = {
	keys         = ( "origin" ),
	table        = "offender_origin",
	value_field  = "strikes",
	expire_field = "expire",
	create       = 1,
	update       = 1,
	count        = 1,
	timeout      = 24h,
	extend       = 1,
	cleanup      = 1
}

# 5. Fixed-window burst detectors (evaluated only for unknown senders)
hitlist[unknown_conn_burst] = {
	keys    = ( "hostaddr_str" ),
	timeout = 5m,
	extend  = 0
}
hitlist[unknown_sender_burst] = {
	keys    = ( "origin", "envfrom_domain" ),
	timeout = 15m,
	extend  = 0
}
```

## IMPLEMENTATION NOTES

Third party distributors of binary packages may split a full mopher build into several complementary packages in order to make some dependencies optional. In such cases, it is possible that some modules are not available on your system even though they are documented here.

## SEE ALSO

[mopher(7)](mopher.7.md), [mopherd(8)](mopherd.8.md), [mopherctl(8)](mopherctl.8.md)
