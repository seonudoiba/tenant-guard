# Token format (v1)

A tenant token is a short string the application signs and the proxy checks. This
page describes the format, so you can write a signer in any language.

```text
v1.<tenant>.<actor>.<expiry>.<nonce>.<mac>
```

| Field | Content | Encoding |
|---|---|---|
| `v1` | The format version | literal |
| `tenant` | A tenant id (`42`, or a string id), `*` (all tenants) or `*:ro` (all tenants, read only) | base64url of the UTF-8 text, no padding |
| `actor` | Who acts, for the audit log, such as `user:381`; empty when unused | base64url of the UTF-8 text, no padding |
| `expiry` | When the token stops binding, in Unix seconds | decimal digits |
| `nonce` | 12 random bytes, so two tokens for the same tenant differ | base64url, no padding |
| `mac` | HMAC-SHA256 over everything before the last `.`, keyed with the signing key | base64url, no padding |

**Rules:**
- **Key:** the key is the *content* of the key file, as bytes, with leading and
  trailing whitespace removed. It isn't base64-decoded or hex-decoded, and it
  must be at least 32 bytes long.
- **Which key:** tokens for `*` and `*:ro` must be signed with the platform key
  (`platform_secret_file`); any other tenant, with the ordinary key
  (`secret_file`). During a rotation, the proxy also accepts the ordinary key's
  previous value (`previous_secret_file`).
- **Integer ids:** with `id_type = "int"`, the tenant must be a decimal integer.
- **Checking:** the proxy compares the MAC in constant time, and refuses a token
  whose expiry has passed when it binds.

## Signers

These files are tested against the proxy's own verification by
`tests/e2e/docs.sh`, each one whenever its language is installed.

PHP:

```php
{{#include signers/sign.php}}
```

Python:

```python
{{#include signers/sign.py}}
```

Node.js:

```js
{{#include signers/sign.mjs}}
```

Go:

```go
{{#include signers/sign.go}}
```

Java:

```java
{{#include signers/TenantToken.java}}
```

Ruby:

```ruby
{{#include signers/sign.rb}}
```

From the command line, the proxy can sign and check tokens with the keys in its
config:

```bash
tenant-guard token sign --tenant 42 --actor admin:17 --ttl 600
tenant-guard token verify 'v1.NDI.…'
```

## Test vectors

Expiry `4102444800` (1 January 2100), and nonce bytes `00 01 02 … 0b`
(`AAECAwQFBgcICQoL`).

| Key | Tenant | Actor | Token |
|---|---|---|---|
| `0123456789abcdef0123456789abcdef` | `42` | `user:381` | `v1.NDI.dXNlcjozODE.4102444800.AAECAwQFBgcICQoL.cs15torngnJsffBCDk5cZ8Bh7FpPNmpnhk4-WIE6bmw` |
| `platform-key-0123456789abcdef-0123` (platform key) | `*:ro` | `job:report` | `v1.Kjpybw.am9iOnJlcG9ydA.4102444800.AAECAwQFBgcICQoL.zQiC02m4O_XbcNbiODOGK2Hr059ZwttGPsNxlULfccg` |

A signer that uses a fixed nonce and that expiry should produce these exact
strings.
