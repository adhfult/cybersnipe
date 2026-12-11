# Selecting a program when the structured scope table is unreadable

HackerOne's structured scope is not reachable without credentials: `policy_scopes.json`
returns 406, `scopes.json` returns 401, and `https://hackerone.com/<handle>` is a ~7 KB
JavaScript shell (grep it for `scope` -> 0 hits). Only `?format=json` gives usable text,
and its `policy` field is prose. So a scout can only authorize origins the **policy prose
names verbatim**; anything whose scope lives solely in the table is unworkable and must be
recorded as such rather than guessed.

## Bulk pass (one tick, whole eligible array)

1. Extract every handle from `program_shortlist.json` -> `eligible`, one per line.
2. Loop `python3 fetch.py "https://hackerone.com/<handle>?format=json" --save pol/<handle>.json`.
   152 programs take ~2 minutes; pace with a short sleep.
3. Score each policy by extracting `https?://([A-Za-z0-9.\-_]+)` and dropping noise hosts
   (hackerone.com, docs.hackerone.com, www.owasp.org, github.com, docs.google.com,
   portswigger.net, apps.apple.com/play.google.com, and other vendors' doc domains used in
   examples). What remains is the candidate test surface.
4. Cross-tabulate with keyword flags over the same text: `sign up`, `signup`, `register`,
   `create an account`, `credential`, `api key`, `invitation`, `test account`, `mobile`,
   `automated scan`, `sandbox`, `staging`, `prohibited`. Flag presence is a *screening
   hint*, not proof: read the surrounding sentence before rejecting.
5. Walk the ranked `eligible` array in order and stop at the first program that passes.
   Write one line per rejection in `lead_settlement.md` naming the observed basis ("policy
   names zero non-directory hosts", "requires H1 Credential Management", "forbids testing
   the only named host"). A later tick must not have to re-derive it.

## What passes the screen

A program passes when the policy prose contains (a) at least one exact `https://host`, with
no wildcard in the host, (b) a sentence that authorizes or restricts testing to those
hosts, and (c) a path to the host that does not require account creation. Purpose-built
hosts are the best find: `bug-bounty-*` staging clusters, `*-sandbox.*`, `pentest*.*`
tenants, `staging.*`. Marketing/consumer hosts score poorly because every hypothesis needs a
session.

Reject, with the reason recorded:

- scope only as a wildcard family (`*.amazon`, `*.grindr.com` subdomains minus excludes);
- owner-assisted credentials (H1 Credential Management, invitation email, Google Form,
  docker login handed to the researcher);
- account creation as the first step of the stated test plan (this pipeline cannot sign up);
- the only named asset is a third-party host (Shopify storefront, `cantina.xyz`, docs on
  another vendor's domain);
- the policy forbids testing the one host it names (Phabricator: "DO NOT TEST
  secure.phabricator.com");
- mobile-app-only scope, or SSRF bait hosts that need an attacker-controlled server.

## Quote discipline

`in_scope_assets[].quote` must be copied from the policy, one sentence per asset, and
`active_testing_evidence` must be the sentence that authorizes *contact*, not the sentence
that authorizes *payment*. Check for a safe-harbour paragraph explicitly: some policies
(e.g. Braze) have none, and that absence belongs in the handoff and the card rather than
being papered over.
