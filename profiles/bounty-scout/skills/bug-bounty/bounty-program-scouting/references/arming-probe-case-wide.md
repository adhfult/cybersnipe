# Is active testing armed? One probe, and read the body

`fetch.py` calls `scope_client.get()`, which raises `Denied` on any 403 and discards the
body. A scope refusal and an *unarmed case* both arrive as 403, so `fetch.py` prints only
`REFUSED: scope proxy denied the request` and cannot tell them apart. Never report that as
"host out of allowlist" and never assume the program itself is the problem.

Use a body-preserving probe (same directory-mode GET, no 403 short-circuit):

```python
# probe.py -- import scope_client for the socket path, then read the whole reply
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(scope_client.socket_path())
s.sendall(f"GET {url} HTTP/1.1\r\nHost: {u.hostname}\r\nConnection: close\r\n"
          f"User-Agent: hermes-scope-client/1\r\nX-HackerOne-Research: hermes-bounty-pipeline\r\n\r\n")
# status line + raw body; print len(body) and sha256(body)
```

## The unarmed signature (exact)

```
HTTP/1.1 403 Forbidden
Content-Type: text/plain; charset=utf-8
Content-Length: 61

body: "denied by scope proxy: active HTTP testing is not authorized\n"
sha256: 22c4973e59b794e0bd5cf7b04c330df2c8e9073ab81e42d1c70e1307039127f5
```

## It is CASE-WIDE, not program-specific (measured 2026-12-03T00:18Z)

Three different programs, three different in-scope origins, one identical 61-byte body:
`oauth.deriv.com` (researcher, twice), `www.grammarly.com` (superhuman, rank 0),
`portswigger.net` (portswigger, rank 2). So **do not rotate to another program to escape the
refusal** — carding any live lane produces the same 403 and burns the tick. The case needs
one grant (allow_active_testing true, GET/HEAD, exact origins), not a better target list.

One probe per candidate origin is safe: the proxy refuses before egress, so 0 bytes reach
the target and the attempt is a measurement of the authorization object, not contact with
the program. Cap it at one or two probes; more prove nothing new.

## What to do with the result

- 61-byte refusal -> write `handoff.json` with `selected: null`, put the probe (origin,
  status, bytes, sha256, body) in `reason`, and name the program whose origin you probed.
  Do not create a research card.
- any real HTTP response -> the case is armed for that origin; then the policy work
  matters (quote the scope sentence and the authorization sentence) and a live card is legal.

## The source-only fallback is also closed (screened 2026-12-03T01:15Z)

When live is unarmed, do not card a source-only program to avoid a null tick without
checking the policy's own gate. All 13 entries in `program_shortlist.json` with a
non-`unverified` `source_payability` are closed, each by its own text:

| rank | program | source_payability | why it cannot pay source-only |
|---|---|---|---|
| 3 | basecamp | not-named | "In general, vulnerabilities in our open-source projects that don't translate into a vulnerability in our paid in-scope apps won't be eligible for a bounty." — translation needs the unarmed live lane |
| 8 | enjin | not-named | "We will not accept any reports revolving around code analysis" |
| 20 | databricks | not-named | MLflow/Redash issues must go to the upstream repo security pages |
| 23 | crypto | not-named | structured scopes name no source row |
| 32 | toolsforhumanity | covered | policy bars source-review-only findings |
| 53 | 8x8-bounty | not-named | code-only downgrade |
| 58 | plaid | covered | live false, account-gated, GitHub row discretionary |
| 60 | fetlife | not-named | live false, scopes name no source row |
| 91 | phabricator | not-paying | no bounty-eligible asset row |
| 96 | ruby | not-paying | no bounty-eligible asset row |
| 111 | doppler | covered | covered row is third-party bugsnag-js only |
| 150 | vercel | covered | already carded (t_3cc75eef); 4 lanes closed |
| 151 | wordpress | covered | already carded (t_ae1ba9a1); blocked on undeliverable pin bytes |

Ranks 0-2 and 4-7 (superhuman, snapchat, portswigger, hubspot, affirm, bykea, goldmansachs)
carry no source repos at all, so they are live-only. With active testing unarmed, every one
of the 152 eligible programs is unworkable this tick — write the null and say so with these
quotes, which is a complete screening result, not a withheld card.

## Still unarmed at 2026-12-03T02:16Z — and what to ask the owner to arm

Re-probed `https://www.grammarly.com/` (superhuman, rank 0): 403 / 61 B / same sha256
`22c4973e…`, byte-identical to the 00:18Z and 01:16Z runs. Nothing changed in the case
between ticks, so a null handoff is the correct repeat; the useful artifact is the arming
request, not another probe.

Do not ask for rank 0 by default. Read the scope prose first, because the top three differ
in how cardable they are the moment a grant lands:

- **superhuman (rank 0, $30k/$13k/$3k)** — scope is wildcard prose only
  (`` `*.grammarly.com` `*.coda.io` `*.superhuman.com` ``), so any exact origin in
  `AUTHORIZATION.json` is an instance you chose, not a host the policy spells out. Its
  authorization sentence is explicit and quotable: *"Activities conducted in accordance with
  this policy will be considered authorized and exempt from legal action."* The $100k CTF
  needs an authenticated Grammarly doc session, so it is not the autonomous lane.
- **snapchat (rank 1, $35k)** — the prose names no in-scope host at all (`support.snapchat.com`
  appears only as a support link). Not quotable as an origin; skip for arming.
- **portswigger (rank 2, $15k)** — the only top-3 program that names an exact host in the
  payout table (*"SQL injection on portswigger.net"*) and forbids subdomains outright
  (*"Non-whitelisted subdomains of portswigger.net are** strictly out of scope**. Do not test
  these."*), so the armed scope is exactly `https://portswigger.net` GET/HEAD, with
  `/web-security/` excluded (*"Our Web Security Academy ... As such, it's excluded from our
  bounty program."*). Throttle rule: *"please throttle all tools to one request per second"* —
  tighter than the 0.2 r/s owner limit, consistent. Unauthenticated, no login, no account.

So the arming request to make is `https://portswigger.net` (or `*.grammarly.com` if the owner
prefers rank 0); with either one armed the next tick cards immediately.
