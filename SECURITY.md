# Security policy

tenant-guard is a security boundary: a bug that lets one tenant read or change
another tenant's rows is a vulnerability, even if it needs unusual SQL.

## Reporting a vulnerability

Report it privately through GitHub:
**[Report a vulnerability](https://github.com/seonudoiba/tenant-guard/security/advisories/new)**
(the repository's *Security* tab, then *Report a vulnerability*).

Please don't open a public issue, pull request or discussion for it.

A good report has:
- the statement or packet sequence, and the registry it runs against;
- the tenant the session is bound to and the mode (`observe`, `enforce`, `strict`);
- what reached the database (the audit log's `sql_rewritten`, or the general log);
- the version (`tenant-guard --version`) and the database version.

## What to expect

| Step | Within |
|---|---|
| We confirm we got the report | 3 working days |
| We tell you whether we treat it as a vulnerability, and how severe | 10 working days |
| A fix is released for a confirmed high or critical issue | 30 days, sooner where we can |

We agree on the disclosure date with you. Advisories are published as GitHub
security advisories with a CVE, and name you unless you ask us not to.

## Supported versions

Fixes go to the latest minor version and the one before it.

| Version | Supported |
|---|---|
| 0.9.x (release candidates) | Yes, until 1.0 |
| Earlier 0.x | No: upgrade |

## What is in scope

In scope: anything that breaks the [threat model](docs/book/src/threat-model.md)'s
guarantees, for example:
- a tenant session reading, changing or inferring rows of another tenant;
- a statement the proxy forwards in `enforce` mode that it should refuse;
- a `*:ro` session writing anything;
- forging, replaying past expiry, or widening a token;
- bypassing proxy login, or reaching the backend with the proxy's credentials;
- a crash, hang or unbounded memory use that a client can trigger before or
  after login.

Out of scope (documented limits, not vulnerabilities):
- a database that accepts the application's traffic without going through the
  proxy;
- an attacker who has the token signing key or the proxy's config;
- tables registered with the wrong kind (`registry check` reports this);
- side channels such as timing and row counts in error messages from the
  database itself.

If you're not sure, report it anyway.
