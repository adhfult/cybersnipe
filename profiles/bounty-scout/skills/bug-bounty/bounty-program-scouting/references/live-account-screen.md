# Screening eligible live programs for an account-free surface

Run as a plain `python3 file.py` in the scout workspace (never `python3 -c` or a heredoc — both are
refused in unattended single-query mode). Caches every policy under `pol/`.

```python
import json, os, re, sys, time
sys.path.insert(0, '/workspace'); import scope_client
d = json.load(open('/workspace/program_shortlist.json'))
ACCOUNT = re.compile(r"(sign ?up|signup|register (a|an|your)|create (a|an|your|your own)? ?(account|test user|test account)|test account|test user|log ?in|login|credentials|@wearehackerone|wearehackerone\.com)", re.I)
for e in d['eligible']:
    if e.get('has_live_surface') is not True: continue
    p = f"/workspace/pol/{e['handle']}.json"
    if not os.path.exists(p):
        s, h, body = scope_client.get(f"https://hackerone.com/{e['handle']}?format=json")
        open(p, 'w').write(body.decode('utf-8', 'replace')); time.sleep(0.15)
    pol = json.load(open(p)).get('policy') or ''
    hits = [s for s in re.split(r'(?<=[.!?])\s+|\n', pol) if ACCOUNT.search(s)]
    print(e['handle'], len(pol), len(hits))
```

89 live-surface programs take ~90s and about 1.5 MB. Then group URLs per policy with
`https?://([A-Za-z0-9.*-]+\.[A-Za-z]{2,})` to see which policies name an owned host in prose
(rather than only in the portal Scope tab, which `?format=json` does not expose).

## Results, 2026-12-01 (153 eligible, 89 with has_live_surface=true)

- 81 policies carry explicit account/signup language. Every top-ranked one does: superhuman
  ("only interact with test accounts that you own"), snapchat, hubspot ("@WEAREHACKERONE.COM"),
  deriv ("self sign up"), goldmansachs, anthropic, hypr-corp (credentials by request form), bykea
  (Signal >= 3 or email).
- 8 carry none, and the naive regex is not enough — read them by hand:
  - `udemy` — "Please create a **new account** or team plan for your testing" (markdown bold hides it)
  - `moonpay`, `wisdomtree` — no owned host named in prose; scope is portal-only
  - `phabricator`, `ruby` — `source_payability: not-paying`
  - `wordpress` — 0 resolved reports
- 4 name an owned host in prose and pay for application logic, so these are the only ones worth a
  grant check:

| program | host | authorization wording | payout |
|---|---|---|---|
| portswigger | `portswigger.net` apex | payout line `SQL injection on portswigger.net` + `Targeting subdomains of portswigger.net` forbidden; `/web-security` excluded; 1 req/s | $15,000 stated |
| clear | `www.clearme.com`, `web-edge.clearme.com` | `## Public Website (www.clearme.com & web-edge.clearme.com) Testing`; requires `X-Bug-Bounty: HackerOne-<username>` | discretionary |
| sorare | `www.sorare.com` | "scope covers all software vulnerabilities in services provided by Sorare through its https://www.sorare.com website" | mentioned |
| s-pankki | `www.s-pankki.fi` | scope block is the URL; "limited strictly to ... services listed in the scope"; no automated tools | mentioned |

## Pitfalls

- Do not infer autonomy from `has_live_surface=true`. It means the policy names a web asset, not that
  the asset is reachable without credentials.
- Do not treat a host quoted only as a `hackerone.com` or `docs.hackerone.com` link as in scope
  (moonpay, wisdomtree do exactly this) — that is boilerplate, not scope.
- The portal Scope tab is a JS shell and `?format=json` omits structured scopes, so a policy whose
  only scope statement is "assets listed in the scope section" is unquotable; it cannot produce an
  `in_scope_assets` entry no matter how clean the prose looks.
- A card needs a verifiable grant before any of this matters: `scripts/active_testing_grant.py` is
  absent from the scout sandbox, so grant-ready research here stays a parking list, not a card.
