# mopherd(8)

*mopher 0.7.2 — December 16, 2026*

## NAME

**mopherd** — the mopher before-queue SMTP/SMTPS proxy daemon

## SYNOPSIS

**mopherd** [`-hfC`] [`-d` *level*] [`-c` *file*] [`-p` *pidfile*]

## DESCRIPTION

**mopherd** is a standalone, multi-threaded before-queue SMTP/SMTPS proxy daemon with TLS termination. It evaluates ACL rules from [mopherd.acl(5)](mopherd.acl.5.md) across every SMTP stage, validates recipients live against configured backend MTAs, and relays accepted messages before returning the final SMTP verdict.

Available options are:

- `-h`  
  Show usage message.
- `-f`  
  Run in foreground, don't detach from the controlling terminal.
- `-C`  
  Check configuration file syntax and exit.
- `-d` *level*  
  Set logging severity level to *level* (0-7, default 6 / `LOG_INFO`; overrides *log_level* in [mopherd.conf(5)](mopherd.conf.5.md)).
- `-c` *file*  
  Read configuration from *file*.
- `-p` *pidfile*  
  Create a PID file in *pidfile*.

## SIGNALS

- `SIGHUP`  
  Reload TLS certificates/keys (both client-facing and backend CA stores) and DKIM signing keys without interrupting active connections. If any certificate or key fails validation, the previous contexts remain active. The same reload can also be triggered synchronously via `mopherctl reload`.
- `SIGTERM`, `SIGINT`  
  Stop accepting new connections, wait for active SMTP sessions to finish, and exit cleanly.

## FILES

- `/etc/mopher/mopherd.conf`  
  Configuration file for the mopher daemon.
- `/etc/mopher/mopherd.acl`  
  List of rules enforced by the mopher daemon.

## SEE ALSO

[mopher(7)](mopher.7.md), [mopherd.conf(5)](mopherd.conf.5.md), [mopherd.acl(5)](mopherd.acl.5.md)
