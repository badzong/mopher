# mopher(7)

*mopher 0.7.0 — December 17, 2026*

## NAME

**mopher** — standalone before-queue SMTP/SMTPS proxy and mail filter

## DESCRIPTION

The mail gopher (mopher) is a standalone, multi-threaded before-queue SMTP/SMTPS proxy with TLS termination. It reads a list of rules and acts on each incoming mail delivery attempt based on various criteria and existing states, validates recipients live against the receiving MTA at RCPT TO (with optional per-domain backend routing), and forwards accepted messages before returning the receiving MTA's final SMTP verdict. Mopher keeps no persistent mail queue; its design is modular and its rule language can be extended through a variety of loadable mopher modules.

The following list describes mopher's core features:

- **Before-Queue SMTP/SMTPS Proxy & TLS**  
  Mopher listens on one or more SMTP/STARTTLS sockets and optional implicit-TLS (SMTPS) sockets with OpenSSL TLS termination, zero-downtime certificate and key reloads via `SIGHUP` or `mopherctl reload`, optional mandatory STARTTLS, and client certificate (mTLS) inspection. Backend connections support none, opportunistic, required STARTTLS, and implicit TLS with SNI and certificate verification, Postfix XFORWARD, HAProxy PROXY v1, round-robin failover, and per-domain routing via *backend_route*.
- **RAM-to-Disk Message Spooling**  
  Incoming message bodies below *message_memory_limit* are buffered in RAM and automatically spill to unlinked temporary files in *spool_dir* when larger, ensuring aborted or rejected messages leave no files on disk.
- **Protocol Hardening & Limits**  
  Strict CRLF enforcement (SMTP smuggling protection), STARTTLS pipelining and state-reset guards, NUL-byte rejection, global and per-IP connection limits, granular command/DATA/session/handshake timeouts, and per-session message, recipient, header, line, and error limits.
- **Greylisting**  
  Mopher supports indiscriminate and selective greylisting. It lists either individual addresses or whole domains (based on reverse lookups and rules provided by Mozilla's Public Suffix List) and keeps track of all retries by a particular origin. Listing domains avoids cases where several load balancing MTAs are trying to deliver the same message, while counting retries (and acting upon the result) can speed up the inevitable.
- **Whitelisting**  
  Mopher supports whitelisting origins (address or domain) based on their amount of successfully delivered messages. It also tracks penpals, which are triplets containing the origin, the sender- and the recipient-address. Whitelisting based on penpals is the prefered strategy when dealing with Email providers that host large numbers of legitimate users but also significant amounts of spammers.
- **Tarpitting**  
  Mopher supports delaying incoming mail delivery attempts. Tarpitting, like any other action, can be applied selectively.
- **Generic Storage**  
  All tables kept by mopher are accessed through a generic interface. The selection of backends is therefore only limited by the amount of available database modules. Currently, several backend modules are provided.
- **Custom Logging**  
  Mopher uses a well structured default log format and allows for additional custom logging at any stage, which also includes the access to all symbols available at that particular stage.
- **Custom Headers**  
  The injection of custom headers is possible. Like with custom logging, all symbols available at a particular stage are also available when defining a custom header and its content.
- **Control Socket**  
  Communication with a running mopher daemon is possible through its control socket, supporting table dumps, greylist whitelisting, and live TLS certificate and DKIM key reloads.

Successfully configuring and running mopher requires a basic understanding of SMTP and its various stages. Users are also encouraged to consult [mopherd.acl(5)](mopherd.acl.5.md), in order to get an overview of the basic language and its expressions.

The following list describes mopher's module features:

- **Local: Clam AntiVirus**  
  Support for clamd queries.
- **Local: MaxMind GeoIP2**  
  Support for MaxMind GeoLite2/GeoIP2 (.mmdb) lookups.
- **Local: Rspamd**  
  Native HTTP/1.1 `/checkv2` integration over TCP or Unix socket exposing score, action, spam flag, rewritten subject, and matched symbols.
- **Local: SpamAssassin**  
  Support for spamd queries.
- **Network: Black- and Whitelists**  
  Support for IPv4 and IPv6 DNSBL queries.
- **Authentication: SPF, DKIM, DMARC, and ARC**  
  Built-in SPF (RFC 7208), DKIM verify and per-domain / dual-algorithm (RSA-SHA256 + Ed25519-SHA256) signing (RFC 6376 / RFC 8463) with IP/CIDR and forward-confirmed PTR sender MTA restrictions, DMARC (RFC 7489), ARC verify/seal (RFC 8617), and Authentication-Results (RFC 8601).
- **Tracking: Hitlists and Counters**  
  Configurable multi-key rate-limiting hitlists and post-delivery relay, origin, domain, and penpal counters.
- **Backend: Memory DB**  
  In-memory hash table storage (default).
- **Backend: Berkeley DB**  
  Support for legacy BDB storage.
- **Backend: MySQL / MariaDB**  
  Support for MySQL/MariaDB storage.
- **Backend: PostgreSQL**  
  Support for PostgreSQL storage.
- **Backend: SQLite3**  
  Support for SQLite3 storage.
- **Backend: MongoDB**  
  Support for MongoDB storage.

*Note*: Third party distributors of binary packages may split a full mopher build into several complementary packages in order to make some dependencies optional. In such cases, it is possible that some modules are not available on your system even though they are listed here.

## FILES

- `/usr/sbin/mopherd`  
  The mopher daemon.
- `/usr/sbin/mopherctl`  
  The mopher daemon control utility.
- `/etc/mopher/mopherd.conf`  
  Configuration file for the mopher daemon.
- `/etc/mopher/mopherd.acl`  
  List of rules enforced by the mopher daemon.
- `/usr/lib/mopher`  
  Directory containing loadable mopher modules.

## SEE ALSO

[mopherd(8)](mopherd.8.md), [mopherctl(8)](mopherctl.8.md), [mopherd.conf(5)](mopherd.conf.5.md), [mopherd.acl(5)](mopherd.acl.5.md)

## AUTHORS

Manuel Badzong, <manuel@badzong.com> Petar Bogdanovic, <petar@smokva.net>

## BUGS

Any issues related to building, running or configuring mopher can be reported at the following location: <https://github.com/badzong/mopher/issues>

There is also a general discussion mailing-list: <https://groups.google.com/d/forum/mopher>
