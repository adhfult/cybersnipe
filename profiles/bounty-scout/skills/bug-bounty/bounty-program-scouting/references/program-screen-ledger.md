# Per-program screen ledger (bounty-scout)

Checked policy text at `https://hackerone.com/<handle>?format=json`. Re-check the live JSON before
relying on a verdict older than a few weeks, but do not re-derive the *reason* — these are
structural properties of the policy.

Hard screens, in order: (1) policy prose names an exact non-wildcard host that the pipeline can
reach, (2) policy contains a real authorization sentence (safe harbor / "considered authorized" /
"will not pursue civil action" / CFAA), (3) cash is stated in policy text, (4) the named host does
not require an account, invite, emulator or credentials.

Structured scope is always unreadable: `/<handle>/policy_scopes` returns a ~1.8 KB client-rendered
JS shell. So a program whose policy says "scope is defined in the Scope tab" is unworkable no
matter how much it pays — you cannot quote a host you never read.

## Verdicts

| handle | rank | verdict | why |
|---|---|---|---|
| snapchat | 0 | unworkable | cash + real CFAA/Good-Faith-Security-Research paragraph, but scope is only "defined in the Scope tab" -> no host quotable. `has_source=false`. |
| portswigger | 1 | unworkable | `portswigger.net` named and payouts exact ($15k/$5k/$1k), but **zero** authorization sentences in the policy; only prohibitions. Without a quote, active testing is not granted. |
| hubspot | 3 | unworkable | no safe-harbor sentence; substantive surface needs a trial portal (`@wearehackerone.com` signup). |
| affirm | 4 | unworkable | no safe-harbor sentence; named hosts are `sandbox.affirm.com` (account-gated) + Firebase/Google docs. |
| bykea | 6 | unworkable | credential-gated by design (Android emulator at "Sibi, Pakistan", Credentials tab, hardcoded OTP). |
| goldmansachs | 7 | unworkable | wildcards only (`*.gs.com`, `*.gsam.com`, `*.marcus.com`); only authorization-adjacent sentence is a prohibition on 3rd-party-hosted apps. |
| enjin | 8 | unworkable | strong CFAA text and $60-$1,500, but `enjin.io` appears only in email addresses; scope in unreadable tab; policy refuses code analysis outright. |
| yoti | 9 | unworkable | no safe-harbor sentence. |
| hypr-corp | 11 | credential-gated | names `pentesting.gethypr.com`, `pentesting2.gethypr.com`, `hypr29170/46478.gethypr.com` + safe harbor, but every tenant needs an invite form, app install and passkey enrolment; rules bind testing to "tenants you own or that have been assigned to you". |
| eternal | 10 | **workable** | `www.zomato.com` named in the policy's own exclusion list, CFAA authorization sentence, $50-$500 stated, no account needed for public pages. |
| s-pankki | 32 | scope ambiguity — skip | names `https://www.s-pankki.fi` once as an intro link and carries the boilerplate safe harbor, but the operative line is "limited strictly to technical security vulnerabilities of S-Pankki services listed in the scope" — i.e. the unreadable table. Generic safe harbor + an intro URL is not a host grant; do not card it on rank alone. |
| evernote | 75 | **workable, carded** (`t_1472c0bb`, 2026-11-25) | `# Test Plan` names the host in prose — "www.evernote.com (excluding evernote.com)" — then instructs "Please conduct your testing mainly on our production server"; safe harbor verbatim; open, 172 resolved, 173 researchers, cash implied by "Time to bounty (from triage) - 5 business days". Apex is explicitly excluded, so only the www origin is safe to grant, and `stage.evernote.com` is authorized but not grantable (subdomain). No public source: fix packet ceiling is a control spec + regression harness. Do not re-card unless the Test Plan changes. |

## Ranking walk method

Fetch the policy of the next N eligible handles and classify with a script rather than reading
each by hand: `offers_bounties`, `submission_state`, `resolved_report_count`, count of
safe-harbor regex hits, and the exact/wildcard host tokens extracted from the policy text. Filter
noise hosts (`hackerone.com`, `wearehackerone.com`, `github.com`, `google.com`, app stores, social
links) before believing a host is scoped.

A program that passes (1)+(2)+(3) but whose only named host is a marketing apex is still worth a
card — but say so plainly and make the inventory hypothesis (E0-style) the first step, so the
researcher spends the run building a route table instead of guessing.

## Tell the researcher what the last run got wrong

Distinguish the two 403 bodies before spending anything: ~61 B "active HTTP testing is not
authorized" = grant absent (stop, report); ~67/69 B "destination not in scope" = scope ruling
(work the intersection). Percent-escapes, backslashes, semicolon parameters and empty segments are
refused at the transport (~147 B), so normalization hypotheses must stick to case / trailing dot /
trailing slash / double slash variants.
