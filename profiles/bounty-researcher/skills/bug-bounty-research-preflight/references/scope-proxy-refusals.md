# Scope-proxy refusal classes and what each one proves

Read the exact refusal string before writing a diagnosis. They are not interchangeable.

| body (byte length seen) | meaning | what settles it |
|---|---|---|
| `denied by scope proxy: destination not in scope: <host>` (~63 B) | host absent from the grant the proxy holds — or a method gate that names the host anyway | a `GET` on the same host (method gate) and a control host |
| `denied by scope proxy: destination is not an eligible asset: <url>` (~122 B, url ends in `/`) | a scope **is** loaded; the asset lookup failed at host level | one `CONNECT`; path form is irrelevant |
| `denied by scope proxy: active HTTP testing is not authorized` (~61 B) on every host incl. raw IPs | blanket deny-all for the case | nothing; block |
| `denied by scope proxy: scope verification is stale (age …)` / `in the future` | freshness gate, keyed on `verified_at` | re-stamp verification, then probe once |
| `denied by scope proxy: invalid destination: …dot segments / percent-escapes…` | traversal-shaped path refused by policy | record BLOCKED, not refuted |

## Host-level vs path-level

`destination is not an eligible asset: https://<host>/` names path `/`. The failure happens
before any granted prefix is considered, so every `/v1/…`-style prefix in the case's
`eligible_http_assets` is unreachable **in principle**. Do not spend requests on path variants,
trailing slashes, or candidate headers to "get past" it.

## A fresh scope file is not proof the grant is armed

The file the worker can read (`/workspace/researcher-scope.json`) and the grant the proxy
enforces are different objects. Discriminator: compare mtimes.

```
stat -c '%n %y' /workspace/researcher-scope.json /run/scope-proxy/proxy.sock
```

If the socket inode was created **after** the scope file was stamped and the origin is still
refused as "not an eligible asset", the refusal is not a stale-load race — the file simply is not
the model being enforced. Block as `capability`, naming "re-stamp the enforcement grant with
<origin> + its prefixes", rather than re-dispatching the same card.

## Never self-arm

Do not write, copy or re-stamp a scope file, and do not route target traffic through the proxy's
absolute-URI ("directory mode") form. Both convert a measurement into self-authorisation.

## Pair with a control every time

A single 403 is ambiguous. One `CONNECT` to the target plus one to a known-good or known-absent
control host, 5 s apart, separates:

- target refused + control refused with a *different* class → proxy live, target host-level denied
- target refused + control `200` → grant holds a different program's scope
- everything identical blanket text → deny-all, no scope at all
