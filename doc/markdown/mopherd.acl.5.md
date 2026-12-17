# mopherd.acl(5)

*mopher 0.7.1 — December 17, 2026*

## NAME

**mopherd.acl** — the mopher daemon access control list

## DESCRIPTION

The **mopherd.acl** file contains a list of rules enforced by [mopherd(8)](mopherd.8.md) at one or more SMTP proxy stages.

Comment lines in **mopherd.acl** start with the `#` character, empty lines are treated as comments. Statements are either definitions or rules and can span multiple lines.

## RULES

A statement is a rule if it has the following structure:

> **stage condition action**

A *stage* is generally named after an SMTP proxy stage and it is therefore necessary to know how the available proxy stages correspond to the various stages of an SMTP transaction:

| **proxy stage** | **SMTP stage** |
| --- | --- |
| init | (session initialized, before connect) |
| connect | (connection established, after implicit TLS if SMTPS) |
| helo | HELO / EHLO (hostname) |
| envfrom | MAIL FROM: (sender) |
| envrcpt | RCPT TO: (one recipient, before backend validation) |
| data | DATA |
| header | (one RFC 5322 header) |
| eoh | (end of headers / blank line) |
| body | (one body chunk) |
| eom | . (end of DATA, before backend DATA transmission) |
| close | QUIT / connection closed |

The proxy stages *envrcpt*, *header* and *body* can be entered one or more times during an SMTP transaction. If the remote host closes the connection prematurely or issues **RSET** while being in any stage between *envfrom* and *eom*, the additional stage *abort* will be entered before entering *close*. If the remote host issues unknown commands during an SMTP session, the additional stage *unknown* will be entered.

After entering a proxy stage, *condition* is evaluated. If the evaluation returns true, *action* is taken. A condition is an *expression*.

## EXPRESSIONS

An expression is recursively defined as one or more expressions, associated by  *arithmetic*, *relational*, *pattern*, *list* and *boolean operators*. Basic expressions are *constants*, *variables*, *symbols*, *functions* and *lists*.

A *constant* is either a string, integer, float or address:

```
"foo"		# string
"1"		# string
""		# string
100		# integer
1.1		# float
::1		# address
127.0.0.1	# address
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

A *variable* begins with a `$` and is a resolvable entity that may be set at any proxy stage (see [ACTIONS](#actions): *set* action).

A *symbol* is a resolvable entity that may or may not be available at a particular proxy stage (see [SYMBOLS](#symbols)).

A *function* is a resolvable entity that is always available and has zero or more parameters (see [FUNCTIONS](#functions)).

A *list* is a searchable entity with zero or more items (see [LISTS](#lists)).

Variables, symbols and functions will only be resolved if they appear in an expression that is being evaluated. Resolving variables, symbols and functions may yield unknown values alias *null* values. Unknown values have a certain effect on the way boolean operators work. If one or more operands in an arithmetic or relational operation is null, the result will be unknown and therefore null.

*Arithmetic operations* ( `+`, `-`, `*`, `/`, `%`) on integers and floats work as one might expect. Implicit type conversion will take place if necessary and possible. Division (`/`) of integers may yield truncated results, addition (`+`) of strings will concatenate them and modulo reduction (`%`) is only defined on integers:

```
"foo" + "bar"	# "foobar"
3 / 2		# 1
3 / 2.0		# 1.5
3 % 2		# 1
3 % 2.0		# error
```

*Relational operations* ( `<`, `<=`, `>`, `>=`, `==`, `!=`) on integers, floats and strings work as one might expect. Implicit type conversion will take place if necessary and possible.

*Pattern operators* ( `~`, `!~`) associate two string operands and interpret the operand on the right-hand side as a sequence pattern described using POSIX Extended Regular Expressions. The pattern is case-sensitive if it contains at least one upper case letter, case-insensitive otherwise.

`~` evaluates true if the string operand on the left-hand side matches the pattern, false othervise. `!~` operates the same way, but inverts the evaluation result.

*List operators* ( `in`) are only defined on lists (see [LISTS](#lists)).

*Boolean operators* ( `!`, `&&`, `||`) mimic their counterparts within the Kleene logic which is a three-valued logic. Truth values of a 3VL consist of *true*, *false* and a third, indeterminate value *unknown* or *null*.

The truth table for `!` (NOT) and any expression *A*:

| **A** | **!A** |
| --- | --- |
| false | true |
| null | null |
| true | false |

The truth table for `&&` (AND), `||` (OR) and any expression *A* and *B*:

| **A** | **B** | **A && B** | **A \|\| B** |
| --- | --- | --- | --- |
| false | false | false | false |
| false | null | false | null |
| false | true | false | true |
| null | false | false | null |
| null | null | null | null |
| null | true | null | true |
| true | false | false | true |
| true | null | null | true |
| true | true | true | true |

Evaluating an *integer* or a *float* will yield false if the particular value is 0, true otherwise.

Evaluating a *string* will yield false if its value is "" (empty) or "0", true otherwise.

Evaluating an *address* will yield false if the address is invalid, true otherwise.

Evaluating a *list* will yield false if the list is empty, true otherwise.

*Note*: During the evaluation of any rule, action will only be taken if condition is true. false and null are equivalent in that case.

*Null tests* (`is null`) evaluate to true (1) if the left-hand expression yields null and false (0) otherwise. *Ternary conditionals* (`cond ? a : b`) evaluate to *a* if *cond* is true, and *b* otherwise.

*Operator precedence*, from highest to lowest:

| **Operators** | **Associativity** |
| --- | --- |
| `!` (logical NOT) | right |
| `* / %` | left |
| `+ -` | left |
| `=` (inline assignment) | right |
| `== != <= >= < > in ~ !~ is null` | left |
| `&&` | left |
| `\|\|` | left |
| `? :` | right |
| `,` (list separator) | left |

## ACTIONS

An action describes how [mopherd(8)](mopherd.8.md) and therefore the MTA, should handle the current SMTP transaction. Actions may have parameters that may or may not be omitted.

If the examples in the following list do not explicitly mention the stage and condition part of a rule, they are implied but omitted for reasons of brevity.

- **continue**  
  The continue action will stop the evaluation of any remaining rules tied to the current proxy stage. Evaluation will continue at the next proxy stage.
- **reject**  
  The reject action will reject the current SMTP transaction with a permanent error code and stop any further processing.
- **discard**  
  The discard action will accept the current SMTP transaction, discard the message silently and stop any further processing.
- **accept**  
  The accept action will accept the current SMTP transaction and stop any further processing.
- **tempfail**  
  The tempfail action will reject the current SMTP transaction with a temporary error code and stop any further processing.
- **greylist** [**delay** *exp*] [**attempts** *exp*] [**deadline** *exp*] [**visa** *exp*]  
  Until both the *delay* and *attempts* thresholds are met, the greylist action will reject the current SMTP transaction with a temporary error code and stop any further processing. Omitted thresholds default to 0 (so specifying only *delay* requires the delay to elapse before the next delivery attempt, and specifying only *attempts* requires that many deferred attempts before acceptance).

  Greylisting an origin (address or domain) means keeping track of the effort made by that origin to deliver a message by a specific sender to a specific recipient. Effort is defined by the *delay* the origin accepts and the number of deferred *attempts* it makes in order to carry out a particular SMTP transaction:

  ```
  # reject until 5 minutes have passed
  #
  greylist delay 5m

  # reject until 2 deferred attempts are recorded
  #
  greylist attempts 2

  # reject until 2 deferred attempts are recorded within 4 hours
  #
  greylist attempts 2 deadline 4h

  # reject until both 5 minutes have passed
  #   and 3 deferred attempts are recorded within 4 hours
  #
  greylist delay 5m attempts 3 deadline 4h
  ```

  After the required effort has been made, [mopherd(8)](mopherd.8.md) will upgrade the greylist triplet (origin, sender and recipient combination) to a *visa* triplet. A visa triplet will allow for undelayed SMTP transactions until it expires:

  ```
  # reject until both 5 minutes have passed
  #   and 3 deferred attempts are recorded within 4 hours,
  #   and issue a visa for 7 days on success
  #
  greylist delay 5m attempts 3 deadline 4h visa 7d
  ```

  Successful SMTP transactions that resemble a valid visa triplet will automatically trigger the renewal of the corresponding visa.

  *Note*: Right before any greylist rules, your **mopherd.acl** should contain one empty greylist rule:

  ```
  # empty greylist rule
  #
  <stage> greylist
  ```

  An empty greylist rule will compare all existing greylist triplets with the current SMTP transaction and, in case a triplet matches, avoid the evaluation of subsequent greylist rules that are tied to potentially costly conditions.
- **tarpit** *exp*  
  The tarpit action will delay the current SMTP transaction (without rejecting it):

  ```
  # delay for 60 seconds
  #
  tarpit 60s
  ```
- **log** *exp*  
  The log action will log any custom message:

  ```
  # log "New connection from some.host.name!"
  #
  log "New connection from " + hostname + "!"
  ```
- **set $***id* = *exp*  
  The set action will set a variable:

  ```
  # set $flag to 1
  #
  set $flag = 1
  ```
- **call** *stage*  
  Invoke a named rule list as a subroutine and resume evaluation at the next rule once the subroutine finishes or executes **return**.
- **return**  
  Return early from a subroutine invoked via **call**.
- **jump** *exp*  
  The jump action will stop the evaluation of any remaining rules tied to the current stage and jump to a different stage:

  ```
  # jump to first rule of stage2 if <condition> is true
  #
  stage1 <condition> jump stage2
  stage1 ...	# not evaluated if <condition> is true
  stage1 ...	# not evaluated if <condition> is true

  stage2 ...
  stage2 ...
  stage2 ...
  ```

  From the perspective of [mopherd(8)](mopherd.8.md), there are no special stages. Every stage is just a named list of rules, but only stages that are named after one of the known proxy stages will be entered during SMTP transactions. Therefore, jumping or calling stages is a way of conditionally extending proxy stages.

  *Warning*: Beware of circular jumps.
- **add header** *exp* **value** *exp*  
  The add header action will add *header* if it doesn't exist and replace its *value* otherwise.
- **insert header** *exp* **value** *exp* [**index** *exp*]  
  The insert header action will always add *header*. If *index* is greater than the number of existing headers, *header* will be added at the end of the list. If *index* is 0 (default), *header* will be added at the beginning of the list.
- **change header** *exp* **value** *exp* [**index** *exp*]  
  The change header action will replace the *value* of an existing *header*. If multiple *header*s exist, *index* may be used to replace only a particular occurence of *header*.
- **delete header** *exp* [**index** *exp*]  
  The delete header action will delete *header*. If multiple *header*s exist, *index* may be used to delete only a particular occurence of *header*.
- **change from** *exp* [**esmtp** *exp*]  
  The change from action will replace the envelope sender address. If *esmtp* is not null, it will be interpreted as a string containing additional ESMTP arguments.
- **add rcpt** *exp* [**esmtp** *exp*]  
  The add rcpt action will add an envelope recipient. If *esmtp* is not null, it will be interpreted as a string containing additional ESMTP arguments.
- **delete rcpt** *exp*  
  The delete rcpt action will remove an envelope recipient. The recipient address must be surrounded by angle brackets.
- **change body** *exp*  
  The change body action will replace the message body.

The actions *greylist*, *tempfail* and *reject* may be complemented by a custom SMTP reply:

- `<action>` **reply** *exp* [**xcode** *exp*] **message** *exp*  
  The MTA will use *reply* as the SMTP reply code, *xcode* as the extended SMTP reply code and *message* as the SMTP reply message:

  ```
  # reject known spammer
  #
  reject reply 550 xcode "5.7.1" message "No thanks, bye!"
  ```

As a standalone before-queue SMTP proxy, [mopherd(8)](mopherd.8.md) enforces *reject*, *tempfail*, *greylist*, and *discard* directly on the client SMTP session without sending DATA to the receiving MTA. When a message is accepted at *eom*, [mopherd(8)](mopherd.8.md) applies any queued envelope, header, or body modifications, streams the message to the receiving MTA, and relays the receiving MTA's final SMTP verdict back to the sending client.

## DEFINITIONS

A definition is a placeholder for any *expression*:

```
# simplify your mopherd.acl with definitions
#
define foo some complicated arithmetic expression
define bar another complicated arithmetic expression

connect log "foo = " + foo
envrcpt log "bar = " + bar
data    log "foo + bar = " + (foo + bar)
```

The evaluation of definitions is not limited in any way. Definitions may contain symbols, functions, operators or anything else that also makes up expressions as defined in the beginning of this document.

## LISTS

A list is a searchable entity containing zero or more objects of any type. In **mopherd.acl**, a comma-separated list of expressions enclosed in parentheses constitutes a list:

```
# list containing strings, floats and addresses
#
("foo", "1", "", 100 + 1.1, ::1, 127.0.0.1)
```

Lists may be assigned to variables and searched with the `in` operator:

```
# assign list to $list
#
set $list = ("foo", "1", "", 100 + 1.1, ::1, 127.0.0.1)

# search $list for items
#
"foo" in $list	# true
100   in $list	# false
101.1 in $list	# true
::1   in $list	# true
```

While there may be few use cases for custom lists, [mopherd(8)](mopherd.8.md) often uses lists for certain multi-valued symbols.

## SYMBOLS

The following list describes symbols known to [mopherd(8)](mopherd.8.md). Type and stage availability are enclosed in parentheses. A symbol is either always available (*any*), exclusively bound to a proxy stage (*name*) or bound to a proxy stage and all stages following that stage (*name**).

*Note*: Evaluating certain symbols will trigger queries or other costly operations. In such cases, [mopherd(8)](mopherd.8.md) will save the result after the first evaluation and serve all subsequent lookups from its cache.

- **backend_queue_id** (string, close)  
  Queue identifier parsed from the receiving MTA's final 250 reply, if present.
- **client_resolve** (string, connect*)  
  Forward-confirmed reverse DNS status: "OK", "FORGED", "FAIL", "TEMP", or "NONE".
- **daemon_name** (string, any)  
  Configured proxy daemon name.
- **hostport** (int, connect*)  
  Remote client TCP port.
- **local_addr** (string, connect*)  
  Local listening IP address that accepted the connection.
- **local_port** (int, connect*)  
  Local listening TCP port that accepted the connection.
- **protocol** (string, connect*)  
  SMTP protocol variant (SMTP, ESMTP, or ESMTPS).
- **server_name** (string, any)  
  Configured server hostname.
- **server_version** (string, any)  
  Mopher version string.
- **tls_active** (int, connect*)  
  1 if TLS is active on the client connection, 0 otherwise.
- **tls_version**, **tls_cipher**, **tls_cipher_bits** (string/int, connect*)  
  Negotiated TLS protocol version, cipher name, and strength in bits.
- **tls_cert_subject**, **tls_cert_issuer**, **tls_verify** (string, connect*)  
  Client certificate subject DN, issuer DN, and verification status (OK, FAIL, or NONE).
- **arc** (string, eom)  
  ARC chain validation result (RFC 8617). Comparable with the pre-defined constants: **ARC_NONE**, **ARC_PASS**, **ARC_FAIL**.
- **arc_chain_len** (int, eom)  
  Number of ARC sets present in the message (0-50).
- **arc_oldest_pass** (int, eom)  
  Oldest ARC instance number whose seal verified cleanly (0 if none or failed).
- **arc_reason** (string, eom)  
  Human-readable explanation for the result in *arc*.
- **arc_seal_domains** (list, eom)  
  List of signing domains (d=) from the ARC-Seal chain.
- **auth_results** (string, eom)  
  RFC 8601 `Authentication-Results` header value summarizing SPF, DKIM, DMARC, and ARC results.
- **body** (string, eom)  
  String containing the whole message body.
- **body_size** (int, eom)  
  Size of message body in bytes.
- **clamav_clean** (int, eom)  
  True (1), if no malware was detected. False (0) otherwise.

  *Warning*: If `clamd(8)` is unreachable or returns an error, *clamav_clean* fails to evaluate and yields *null* (unknown) under Kleene three-valued logic. Comparison and negation rules such as `clamav_clean == 0`, `!clamav_clean`, or `type(clamav_clean) == null` therefore evaluate to false and will *fail open* (delivering unscanned mail). To fail closed on scanner errors, check `is null` explicitly or allow continuation only when `clamav_clean == 1` and tempfail all other cases:

  ```
  eom clamav_clean is null tempfail reply "451" xcode "4.3.0" \\
  	message "Virus scanner unavailable"
  eom clamav_clean == 0 reject reply "550" xcode "5.7.1" \\
  	message "Malware detected: " + clamav_virus
  ```

  The same three-valued evaluation behaviour applies to other external scanner symbols (*spamd_**, *rspamd_**).
- **clamav_virus** (string, eom)  
  Name of detected malware (null when clean or when scanning fails).
- **counter_domain** (int, envfrom*)  
  Number of previously delivered messages for the origin and envelope sender domain.
- **counter_origin** (int, any)  
  Number of previously delivered messages for the origin domain or IP.
- **counter_penpal** (int, envrcpt*)  
  Number of previously delivered messages by origin for penpal.
- **counter_relay** (int, any)  
  Number of previously delivered messages by client IP address.
- **dkim** (string, eom)  
  Overall DKIM signature verification result (RFC 6376 / RFC 8463). Comparable with the pre-defined constants: **DKIM_NONE**, **DKIM_PASS**, **DKIM_FAIL**, **DKIM_POLICY**, **DKIM_NEUTRAL**, **DKIM_TEMPERROR**, **DKIM_PERMERROR**.
- **dkim_algorithm** (string, eom)  
  Signing algorithm (a=) of the primary DKIM signature.
- **dkim_count** (int, eom)  
  Total number of `DKIM-Signature` headers evaluated.
- **dkim_domain** (string, eom)  
  Signing domain (d=) of the primary DKIM signature.
- **dkim_domains** (list, eom)  
  List of all signing domains (d=) with a passing DKIM signature.
- **dkim_identity** (string, eom)  
  Agent or User Identifier (i=) of the primary DKIM signature.
- **dkim_reason** (string, eom)  
  Human-readable reason for the result in *dkim*.
- **dkim_selector** (string, eom)  
  Selector (s=) of the primary DKIM signature.
- **dkim_valid** (int, eom)  
  Number of passing DKIM signatures.
- **dmarc** (string, eom)  
  DMARC evaluation result (RFC 7489). Comparable with the pre-defined constants: **DMARC_NONE**, **DMARC_PASS**, **DMARC_FAIL**, **DMARC_TEMPERROR**, **DMARC_PERMERROR**.
- **dmarc_disposition** (string, eom)  
  Effective DMARC disposition after applying `pct=` sampling. Comparable with **DMARC_POLICY_NONE**, **DMARC_POLICY_QUARANTINE**, **DMARC_POLICY_REJECT**.
- **dmarc_dkim_aligned** (int, eom)  
  1 if a passing DKIM signature aligned with the RFC 5322 From domain, 0 otherwise.
- **dmarc_domain** (string, eom)  
  RFC 5322 `From` header domain evaluated by DMARC.
- **dmarc_org_domain** (string, eom)  
  Organizational domain derived via the Public Suffix List.
- **dmarc_pct** (int, eom)  
  Percentage (0-100) from the published DMARC policy.
- **dmarc_policy** (string, eom)  
  Published DMARC policy (p= or sp=) for the evaluated domain.
- **dmarc_policy_domain** (string, eom)  
  Domain from which the DMARC DNS record was retrieved.
- **dmarc_reason** (string, eom)  
  Human-readable reason for the result in *dmarc*.
- **dmarc_rua** (string, eom)  
  Aggregate reporting URI(s) from the DMARC record, if any.
- **dmarc_ruf** (string, eom)  
  Forensic reporting URI(s) from the DMARC record, if any.
- **dmarc_spf_aligned** (int, eom)  
  1 if SPF passed and aligned with the RFC 5322 From domain, 0 otherwise.
- **dnsbl** (list, connect*)  
  List of non-null DNSBL query results.
- **envfrom** (string, envfrom*)  
  Raw envelope from address.
- **envfrom_addr** (string, envfrom*)  
  Envelope from address without angle brackets.
- **envfrom_domain** (string, envfrom*)  
  Lowercased domain part of the envelope sender address.
- **envrcpt** (string, envrcpt*)  
  Raw envelope recipient address.
- **envrcpt_addr** (string, envrcpt*)  
  Envelope recipient address without angle brackets.
- **envrcpt_domain** (string, envrcpt*)  
  Lowercased domain part of the envelope recipient address.
- **geoip_country_code** (string, any)  
  Country code of origin.
- **geoip_country_name** (string, any)  
  Country name of origin.
- **greylist_attempts** (int, envfrom*)  
  Number of delivery attempts required for origin to whitelist penpal.
- **greylist_connections** (int, envfrom*)  
  Number of attempts made by origin to deliver for penpal.
- **greylist_created** (int, envfrom*)  
  Time of first attempt made by origin to deliver for penpal.
- **greylist_deadline** (int, envfrom*)  
  Number of seconds given to origin to perform *greylist_attempts*, starting from *greylist_created*.
- **greylist_delay** (int, envfrom*)  
  Waiting period in seconds required for origin to whitelist penpal.
- **greylist_delayed** (int, envfrom*)  
  Number of seconds waited by origin to deliver for penpal.
- **greylist_expire** (int, envfrom*)  
  Expiration timestamp of greylist record created by origin trying to deliver for penpal at *greylist_created*.
- **greylist_listed** (int, envfrom*)  
  True (1), if an existing greylist record is associated with origin trying to deliver for penpal. False (0) otherwise.
- **greylist_passed** (int, envfrom*)  
  Number of delivered messages by origin for penpal after associated greylist record was upgraded to visa.
- **greylist_updated** (int, envfrom*)  
  Modification timestamp of greylist record created by origin trying to deliver for penpal at *greylist_created*.
- **greylist_visa** (int, envfrom*)  
  Validity period of upgraded greylist record in seconds.
- **header_name** (string, header)  
  Name of current header.
- **header_value** (string, header)  
  Value of current header.
- **headers** (string, eoh*)  
  String containing message headers.
- **headers_size** (int, eoh*)  
  Size of message headers in bytes.
- **helo** (string, helo*)  
  HELO identification as stated by origin.
- **hostaddr** (addr, any)  
  Address of origin.
- **hostaddr_str** (string, any)  
  Address string of connecting host.
- **hostname** (istring, any)  
  Name of origin, usually a forward-confirmed reverse DNS lookup.
- **id** (string, any)  
  Unique identifier for the current session.
- **ipv6** (int, connect*)  
  1 if the connecting peer uses IPv6, 0 for IPv4.
- **message_id** (string, eoh*)  
  Value of the `Message-ID` header without angle brackets.
- **message_size** (int, eom)  
  Size of entire message in bytes.
- **queue_id** (string, data*)  
  Internal session ID before delivery; updated to the receiving MTA's queue ID once delivery succeeds.
- **origin** (string, any)  
  Origin identifier used for greylisting (address or domain).
- **received** (string, any)  
  Begin of connection timestamp.
- **recipient_list** (list, data*)  
  List of envelope recipient addresses.
- **recipients** (int, envrcpt*)  
  Number of recipients.
- **rspamd_action** (string, eom)  
  Recommended Rspamd action string from `/checkv2`. Comparable with the pre-defined constants: **RSPAMD_NO_ACTION**, **RSPAMD_GREYLIST**, **RSPAMD_ADD_HEADER**, **RSPAMD_REWRITE_SUBJECT**, **RSPAMD_SOFT_REJECT**, **RSPAMD_REJECT**.
- **rspamd_required_score** (float, eom)  
  Rspamd reject threshold score returned for the message.
- **rspamd_score** (float, eom)  
  Rspamd spam score of the current message.
- **rspamd_spam** (int, eom)  
  1 if Rspamd classified the message as spam (action is add header, rewrite subject, soft reject, or reject, or score >= required_score), 0 otherwise.
- **rspamd_subject** (string, eom)  
  Optional rewritten subject returned by Rspamd, or empty string if none.
- **rspamd_symbols** (list, eom)  
  List of matched Rspamd symbol names for the current message.
- **spamd_score** (float, eom)  
  SpamAssassin score of current message.
- **spamd_spam** (int, eom)  
  SpamAssassin verdict on current message.
- **spamd_symbols** (list, eom)  
  List of positive SpamAssassin tests for current message.
- **spf** (string, envfrom*)  
  Sender Policy Framework evaluation result (RFC 7208). Comparable with the following pre-defined constants: **SPF_NONE**, **SPF_NEUTRAL**, **SPF_PASS**, **SPF_FAIL**, **SPF_SOFTFAIL**, **SPF_TEMPERROR**, **SPF_PERMERROR**.
- **spf_domain** (string, envfrom*)  
  Domain evaluated by SPF (MAIL FROM domain, or HELO domain when MAIL FROM is empty).
- **spf_explanation** (string, envfrom*)  
  Optional `exp=` explanation string returned on SPF fail.
- **spf_header** (string, envfrom*)  
  Formatted RFC 7208 `Received-SPF` header value.
- **spf_helo** (string, envfrom*)  
  SPF evaluation result for the HELO/EHLO domain.
- **spf_reason** (string, envfrom*)  
  Reason for evaluation result in *spf*.
- **stagename** (string, any)  
  Name of current proxy stage.
- **subject** (string, eoh*)  
  Content of `Subject` header.
- **tarpit_delayed** (int, any)  
  Accumulated tarpit delay in seconds.
- **unknown_command** (string, unknown)  
  Unknown command issued by origin.

## FUNCTIONS

The following list describes functions available in **mopherd.acl**.

*Note*: While all parameters are expressions, some functions expect a particular type after parameter evaluation.

- `cast(type, exp)`  
  Returns *exp* converted to *type* (string).
- `size(exp)`  
  Returns storage size (int) of *exp*.
- `lower(str)`  
  Returns a lowercased copy of *str*.
- `mailaddr(str)`  
  Returns *str* without enclosing angle brackets ( `<`, `>`).
- `strcmp(str1, str2)`  
  Returns an integer greater than, equal to, or less than 0, according to whether *str1* is greater than, equal to, or less than *str2*.
- `strlen(str)`  
  Returns length (int) of *str*.
- `type(exp)`  
  Returns type (string) of *exp*.

## EXAMPLES

The following example pairs with the dynamic tables configured in [mopherd.conf(5)](mopherd.conf.5.md) to keep regular, familiar email fast while applying mopher's full spam-defense stack against unknown or untypical constellations:

- Established MTAs (*counter_relay*, *counter_origin*, *counter_domain*) and known sender-recipient penpals (*counter_penpal*) skip DNSBL lookups, connect tarpitting, and domain-based greylisting completely.
- Hosts that already delivered clean mail at least once bypass connect tarpitting so proven MTAs are not slowed down.
- Unknown MTAs and untypical constellations (unfamiliar GeoIP country or sender domain for the recipient, missing or forged FCrDNS, DNSBL listings, connection bursts, or prior offender strikes) progressively incur tarpitting, stricter domain-based greylisting, tighter Rspamd thresholds, and dynamic 24-hour offender strikes.
- Malware scanning via ClamAV always fails closed, even on the fast path, and per-recipient profile tables are updated only after clean, low-score delivery.

```
# Site-local defaults (adjust to your region and infrastructure)
define HOME_COUNTRIES   ( "DE", "AT", "CH", "NL", "FR", "GB", "US" )
define OWN_HOSTNAMES    ( "mx.example.org", "example.org" )

# Helper subroutine: record strike against both IP and origin domain
record_strike   set $strike_ip     = offender_ip_strike
record_strike   set $strike_origin = offender_origin_strike
record_strike   return

# Stage 0: INIT -- per-connection state
init    set $risk        = 0
init    set $conn_risk   = 0
init    set $known_mta   = 0
init    set $fast_path   = 0
init    set $rcpt_known  = 0
init    set $geo_unusual = 0

# Stage 1: CONNECT -- fast path for known MTAs vs. early rejection and tarpit
connect hostaddr / 8 == 127.0.0.0 || hostaddr == ::1 || hostaddr / 24 == 10.10.0.0 accept

# Repeat offenders are rejected immediately before HELO/DATA/backend
connect offender_ip_seen >= 3
        reject reply "550" xcode "5.7.1" message "Temporarily blocked due to repeated abuse"
connect client_resolve != "OK" && offender_origin_seen >= 5
        reject reply "550" xcode "5.7.1" message "Origin blocked due to repeated abuse"

# Proven good MTA IP or FCrDNS-verified MTA domain (e.g. multi-IP cloud pools)
# -> Skip DNSBL lookups, burst tracking, and connect tarpitting completely
connect counter_relay >= 3 && offender_ip_seen is null
        set $known_mta = 1
connect counter_origin >= 5 && client_resolve == "OK" && offender_ip_seen is null
        set $known_mta = 1
connect $known_mta == 1
        continue

# Below this line, only unknown or previously-flagged hosts are evaluated
connect offender_ip_seen >= 1                           set $risk = $risk + 3
connect offender_origin_seen >= 1                       set $risk = $risk + 2

connect client_resolve == "FORGED"                      set $risk = $risk + 3
connect client_resolve == "FAIL"                        set $risk = $risk + 2
connect client_resolve == "TEMP"                        set $risk = $risk + 1

# DNSBL checks (lazy: never queried for known MTAs)
connect !(bl_spamhaus is null) && !(bl_spamcop is null) call record_strike
connect !(bl_spamhaus is null) && !(bl_spamcop is null)
        reject reply "550" xcode "5.7.1" message "Rejected: listed on multiple DNSBLs"
connect !(bl_spamhaus is null)                          set $risk = $risk + 4
connect !(bl_spamcop is null)                           set $risk = $risk + 2
connect !(bl_barracuda is null)                         set $risk = $risk + 2

# Connection burst from an unknown IP
connect unknown_conn_burst > 10                         set $risk = $risk + 3
connect unknown_conn_burst > 30                         call record_strike
connect unknown_conn_burst > 30
        tempfail reply "421" xcode "4.7.0" message "Too many connections from unknown host"

# Global unfamiliar country raises base risk (refined per recipient in envrcpt)
connect !(geoip_country_code is null) && !(geoip_country_code in HOME_COUNTRIES)
        set $risk = $risk + 1

# Proportional connect tarpit -- only for hosts with zero prior clean deliveries
connect (counter_relay >= 1 || (counter_origin >= 1 && client_resolve == "OK")) && offender_ip_seen is null && $risk < 3
        set $conn_risk = $risk
connect (counter_relay >= 1 || (counter_origin >= 1 && client_resolve == "OK")) && offender_ip_seen is null && $risk < 3
        continue
connect $risk >= 5                                      tarpit 30s
connect $risk >= 3 && $risk < 5                         tarpit 20s
connect $risk < 3                                       tarpit 10s
connect                                                 set $conn_risk = $risk

# Stage 2: HELO / EHLO -- hygiene checks for unknown hosts
helo    $known_mta == 1                                 continue
helo    lower(helo) in OWN_HOSTNAMES                    call record_strike
helo    lower(helo) in OWN_HOSTNAMES
        reject reply "550" xcode "5.7.1" message "Forged HELO impersonating local host"
helo    helo !~ "\\."                                 set $risk = $risk + 2

# Stage 3: ENVFROM -- domain reputation and SPF check for unknown origins
envfrom set $risk        = $conn_risk
envfrom set $fast_path   = 0
envfrom set $rcpt_known  = 0
envfrom set $geo_unusual = 0

envfrom counter_domain >= 3 && offender_ip_seen is null set $fast_path = 1
envfrom $fast_path == 1                                 continue

envfrom spf == SPF_FAIL && $risk >= 4                   call record_strike
envfrom spf == SPF_FAIL && $risk >= 4
        reject reply "550" xcode "5.7.23" message "SPF fail from high-risk host"
envfrom spf == SPF_FAIL                                 set $risk = $risk + 3
envfrom spf == SPF_SOFTFAIL                             set $risk = $risk + 1
envfrom spf_helo == SPF_FAIL                            set $risk = $risk + 1
envfrom unknown_sender_burst > 15                       set $risk = $risk + 2

# Stage 4: ENVRCPT -- constellation awareness and tiered domain-based greylisting
# Fast Path A: proven penpal -> zero greylisting, zero tarpit
envrcpt counter_penpal >= 1 && offender_ip_seen is null set $fast_path = 1
envrcpt $fast_path == 1                                 continue

# Read-only per-recipient profile lookups
envrcpt rcpt_domain_seen >= 1                           set $rcpt_known = 1
envrcpt !(geoip_country_code is null) && !(geoip_country_code in HOME_COUNTRIES) && rcpt_country_seen is null
        set $geo_unusual = 1

# Fast Path B: known MTA + known sender domain for recipient + familiar country
envrcpt $known_mta == 1 && $rcpt_known == 1 && $geo_unusual == 0
        set $fast_path = 1
envrcpt $fast_path == 1                                 continue

# Score untypical recipient constellations
envrcpt $rcpt_known == 0                                set $risk = $risk + 1
envrcpt $geo_unusual == 1                               set $risk = $risk + 2
envrcpt $risk >= 6                                      tarpit 15s

# Tiered domain-based greylisting (keyed on origin + envfrom + envrcpt)
envrcpt $known_mta == 1 && $risk <= 2
        greylist delay 2m attempts 1 deadline 6h visa 30d
        reply "451" xcode "4.7.1" message "Greylisted temporarily, please retry shortly"
envrcpt $known_mta == 1 && $risk <= 2                   continue

envrcpt $risk <= 3
        greylist delay 5m attempts 1 deadline 12h visa 14d
        reply "451" xcode "4.7.1" message "Greylisted, please retry in a few minutes"
envrcpt $risk <= 3                                      continue

envrcpt $risk > 3
        greylist delay 10m attempts 2 deadline 6h visa 7d
        reply "451" xcode "4.7.1" message "Deferred due to suspicious sender profile"

# Stage 5: EOM -- fail-closed malware, auth, adaptive Rspamd, and learning
eom     clamav_clean is null
        tempfail reply "451" xcode "4.3.0" message "Virus scanner temporarily unavailable"
eom     clamav_clean == 0                               call record_strike
eom     clamav_clean == 0
        reject reply "550" xcode "5.7.1" message "Malware detected: " + clamav_virus

# DMARC policy enforcement (respect ARC pass for legitimate forwarders)
eom     dmarc == DMARC_FAIL && dmarc_disposition == DMARC_POLICY_REJECT && arc != ARC_PASS
        call record_strike
eom     dmarc == DMARC_FAIL && dmarc_disposition == DMARC_POLICY_REJECT && arc != ARC_PASS
        reject reply "550" xcode "5.7.1" message "DMARC policy reject"
eom     dmarc == DMARC_FAIL && dmarc_disposition == DMARC_POLICY_QUARANTINE && arc != ARC_PASS
        set $risk = $risk + 3

# DKIM trust boost for signing domains already known to this recipient
eom     dkim == DKIM_PASS && dmarc != DMARC_FAIL && recipients == 1 && rcpt_dkim_seen >= 1
        set $risk = $risk - 2
eom     dkim == DKIM_PASS && spf == SPF_PASS && dmarc == DMARC_PASS && $risk > 0
        set $risk = $risk - 1

# Adaptive Rspamd thresholds
eom     $fast_path == 1 && rspamd_action == RSPAMD_REJECT && rspamd_score >= 18.0
        call record_strike
eom     $fast_path == 1 && rspamd_action == RSPAMD_REJECT && rspamd_score >= 18.0
        reject reply "550" xcode "5.7.1" message "Spam rejected (high confidence)"

eom     $fast_path == 0 && (rspamd_action == RSPAMD_REJECT || ($risk >= 4 && rspamd_score >= 8.0))
        call record_strike
eom     $fast_path == 0 && (rspamd_action == RSPAMD_REJECT || ($risk >= 4 && rspamd_score >= 8.0))
        reject reply "550" xcode "5.7.1" message "Rejected as spam"

eom     $fast_path == 0 && (rspamd_action == RSPAMD_GREYLIST || ($risk >= 4 && rspamd_score >= 5.0))
        tempfail reply "451" xcode "4.7.1" message "Temporarily deferred by content filter"

# Second-stage EOM tarpit only for high-risk unknown hosts
eom     $fast_path == 0 && counter_relay is null && $risk >= 4
        tarpit 20s

# Learn per-recipient profiles only on clean, low-score, single-recipient mail
eom     clamav_clean == 1 && rspamd_spam == 0 && rspamd_score < 2.0 && dmarc != DMARC_FAIL && recipients == 1
        set $learn_domain = rcpt_domain_learn
eom     clamav_clean == 1 && rspamd_spam == 0 && rspamd_score < 2.0 && dmarc != DMARC_FAIL && recipients == 1 && !(geoip_country_code is null)
        set $learn_country = rcpt_country_learn
eom     clamav_clean == 1 && rspamd_spam == 0 && rspamd_score < 2.0 && dkim == DKIM_PASS && recipients == 1 && strlen(dkim_domain) > 0
        set $learn_dkim = rcpt_dkim_learn

# Diagnostic headers
eom     add header "X-Mopher-Path" value ($fast_path == 1 ? "fast" : "inspected")
eom     add header "X-Mopher-Risk" value cast(STRING, $risk)
eom     !(geoip_country_code is null)
        add header "X-Mopher-Country" value geoip_country_code
eom     accept
```

## IMPLEMENTATION NOTES

Third party distributors of binary packages may split a full mopher build into several complementary packages in order to make some dependencies optional. In such cases, it is possible that some modules are not available on your system even though they are documented here.

## SEE ALSO

[mopher(7)](mopher.7.md), [mopherd(8)](mopherd.8.md), [mopherctl(8)](mopherctl.8.md)
