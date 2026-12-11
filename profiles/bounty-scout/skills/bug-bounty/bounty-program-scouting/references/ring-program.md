# Ring (`ring`, id 63606) — the "account wall" note was wrong

Carded **`t_767987dc`** on 2026-11-26T10 (scout `t_ed93f3a7`). Live record at that tick:
`offers_bounties=true`, `submission_state=open`, `resolved_report_count=123`, policy 17,270 chars,
policy sha256 `bacfb8d20f2bc1003d233e5e6f2a6d9aa3252d2ba6129f5f13453d842e1abd8b`.

## The correction

The 2026-11-17 sweep filed ring under "Account walls: (`RingResearcher_` UA + H1-email accounts)".
Both sentences the sweep relied on are how-to, not gates — the same misread that hid hyatt
(see `SKILL.md` on hyatt's L56):

- *"Please create accounts using a HackerOne email to help us track security research activity."*
- *"Make sure to use the User-Agent string RingResearcher_yourh1username while testing."*

Neither forbids unauthenticated GET/HEAD. The policy contemplates researcher-driven active testing and
bounds it (`no more than 5 requests per second to any particular service`), and it extends safe harbour
("Amazon will not bring any legal action…") plus CFAA authorization. Requires the UA header on every request.

## Scope is exact-host, path-wildcard — readable from prose

Heading is `###In Scope Application Domains` (**no space after `###`** — a regex with `###\s+` misses it).
Eight exact hosts, each as `host/\*`: `ring.com`, `api.ring.com`, `app.ring.com`, `oauth.ring.com`,
`billing.ring.com`, `admin.ring.com`, `nw.ring.com`, `fw.ring.com`.

Not derivable without inventing: `http://prd-ring-web-us.prd.rings.solutions` (policy writes plain `http://`,
proxy is https-only) and the wildcard/apex-less `*.blinkforhome.com`, `.immedia-semi.com`.

Award sentence: *"This program awards the vulnerabilities discovered on all Ring, and Blink backend services
& apps available to customers …"*; cash language is *"through bounty rewards"* + *"allocate rewards based on
the severity"*, corroborated by the OpSec carve-out ("We do not reward, but will accept 'Operational Security'
(OpSec) submissions … only receive reputation points"). No dollar figure in policy — do not invent one.

## Non-qualifying list is unusually long — read it before aiming a card

`HTTP 404 codes/pages`, descriptive errors, banner/fingerprinting, public files (robots.txt), clickjacking,
CSRF on anonymous forms, missing security headers, missing rate limiting, SSL issues, `OPTIONS` enabled,
directory listing, Host-header reports without a remote-victim demo, sub-domain takeovers without evidence.
Third-party systems and AWS are out of scope by name. `/opt/hyatt`-style redirect stubs (an in-scope host
302ing to a non-`ring.com` tenant) are the first thing to check — that is how hyatt H1 died.
