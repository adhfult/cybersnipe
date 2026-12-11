# Pitfall: https://-only host extraction under-detects in-scope scope

Screening a policy for "does it name a bare origin" with `https?://([a-z0-9.-]+\.[a-z]{2,})`
misses the very common plain-hostname form:

```
## Hyatt Hotels In Scope Assets
**No additional subdomains unless explicitly mentioned.**
* 140.95.0.0/16.
##ALG In Scope Assets
* booking.cheapcaribbean.com
* book.cheapcaribbean.com
```

A tick that classified Hyatt as "policy names no origin" was wrong in the strong sense and right only
in the weak one: there is no `https://` origin, but there are named hosts. Do not report "no host"
from a scheme-anchored regex.

Rules:
- Classify as **no https:// origin in policy text** (weak, defensible) or **no host at all** (only after
  a plain-hostname pass `\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b` minus doc/third-party noise).
- A host without a scheme still does not give you an origin for `in_scope_assets`; you may form
  `https://<host>` only when the policy authorizes that host, never from a wildcard or an example link.
- Bank policies often list IP ranges (`140.95.0.0/16`) — not an origin, never reportable as one.

Same failure mode on the account leg: "test accounts" in a scope table is a requirement even when the
word "register" never appears in the rules prose.
