# mopherctl(8)

*mopher 0.7.2 — December 16, 2026*

## NAME

**mopherctl** — the mopher daemon control utility

## SYNOPSIS

**mopherctl** [`-h`] [`-d` *level*] [`-c` *file*] [`-s` *host*] *command*

## DESCRIPTION

**mopherctl** controls the mopher daemon.

Available options are:

- `-h`  
  Show usage message.
- `-d` *level*  
  Set logging severity level to *level*
- `-c` *file*  
  Read configuration from *file*.
- `-s` *host*  
  Connect to *host*.

*command* is one of the following:

- dump *table*  
  Print raw content of *table*.
- greylist dump  
  Print formatted content of the greylist-table.
- greylist pass *origin* *from* *rcpt*  
  Temporarily whitelist triplet.
- reload  
  Reload server/backend TLS certificates and DKIM signing keys without dropping active SMTP sessions.

## FILES

- `/etc/mopher/mopherd.conf`  
  Configuration file for the mopher daemon.
- `/etc/mopher/mopherd.acl`  
  List of rules enforced by the mopher daemon.

## SEE ALSO

[mopher(7)](mopher.7.md), [mopherd.conf(5)](mopherd.conf.5.md), [mopherd.acl(5)](mopherd.acl.5.md)
