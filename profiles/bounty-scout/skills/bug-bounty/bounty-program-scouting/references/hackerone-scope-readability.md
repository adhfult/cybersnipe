# HackerOne structured scope is NOT anonymously readable

Measured 2026-11-18 on `sorare`, ~23 GETs through the scope proxy. Stop hunting for scope JSON.

## What you can get

`GET https://hackerone.com/{handle}?format=json` → **200**, a real 6-7 KB record containing `handle`,
`policy`, `profile.website`, `offers_bounties`, `submission_state`, `launched_publicly_at`,
`last_policy_change_at`. It is the authoritative **policy** record and it has **no** `structured_scopes`,
`assets` or `scope` key (verified against the full key set, 49 keys for sorare).

Hash the `policy` string, not the record, when comparing against a card's cited sha256 — the whole-record
hash is different and will look like a mismatch. sorare: policy `99464d7b…b5798` (4,313 chars), record
`1f49af80…eacbcb` (6,594 B).

## What is a wall

| Route | Result |
|---|---|
| `/{h}/policy_scopes` + `X-Requested-With: XMLHttpRequest` | **200 `application/json`, 0 bytes** |
| same, with a warmed `__Host-session` cookie | same: 200, 0 bytes |
| `/{h}/policy_scopes?format=json`, `/{h}/policy_scopes.json`, `/{h}/policy_scopes.csv` | 406, 0 B |
| `/{h}/assets`, `/{h}/scopes.json` | 401 `{"error":"You need to sign in or sign up…"}` |
| `/{h}/scope_versions`, `/{h}/policy_versions` | 406 for JSON; 200 with a 1.8-3.5 KB signed-out JS shell for HTML |
| `/{h}/structured_scopes`, `/programs/{h}`, `/directory/programs/{h}` | 404 |
| `/graphql?query=…` | 404 — the GraphQL reader is POST-only, i.e. outside a GET-only scout envelope |
| program page HTML | signed-out shell; grepping it for the domain finds nothing |

The only structured-scope reader is authenticated (API/GraphQL, credentials, POST).

## The one false negative to avoid

**A 0-byte 200 is an empty response, not an empty scope list.** Never record it as "program lists no
assets" — that would wrongly close a program that is fully in scope. Say "list unreadable anonymously".

## What to do with a scope question instead

First extract the hosts properly — policies state scope in tables, backticked wildcards and plain-domain
sentences, so a `https://`-only grep under-reports. See `references/prose-scope-extraction.md`.

1. Quote the policy sentence that authorizes testing, with the policy sha256, verbatim.
2. Name the asset you can actually justify. `profile.website` (`https://sorare.com`) is a directory
   profile link, **not** an `asset_identifier` grant.
3. If the card asks about a variant (apex vs `www`, wildcard) that only the asset list could settle and
   the policy prose names one host, the verdict is **undetermined** — which operationally equals inaction:
   no handoff, no grant, no traffic. "Undetermined" is not a licence to explore.
4. Write down what would reopen it: a logged-in human capture of Program → Scope. That asset string is
   then enough for `grant_from_handoff`.
