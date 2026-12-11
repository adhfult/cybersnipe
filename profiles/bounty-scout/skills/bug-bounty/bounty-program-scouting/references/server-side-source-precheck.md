# Scout pre-checks for server-side / source-pinned leads

Lessons for choosing and carding a server-side (or source-pinned) target without burning the research budget.

## 1. Screen the top of the ranked list with one policy grep, before reading scope tables

When every high-payout program looks usable, the fastest autonomy refusal is a keyword pass over each policy: `account`, `test account`, `sign up`, `signup`, `register`, `@wearehackerone`, `credential`. Quote the sentence that fails the screen into the settlement table (`program | the sentence that fails it`). This turns "we refused 14 programs" into evidence a reviewer can check, and stops the next run from re-screening the same entries.

Do this for the highest-ranked entries *not already covered by a prior refuse-walk* — not for the whole list. Re-screening already-refused programs is the most expensive way to produce nothing.

## 2. A prior card's toolchain blocker is a claim to verify, not an inheritance

Before carding work a previous run skipped for "wrong interpreter version", test the claim in one command:

```
lua5.1 -e 'local f,e=loadfile("mod.lua") print(f and "PARSES" or e)'
```

Prosody plugins (Jitsi et al.) target **Lua 5.1**, so a "needs lua 5.4" objection against `resources/prosody-plugins/*.lua` is usually wrong. Verify parseability and put the result in the settlement — it converts a skipped axis into a workable one.

## 3. Kill the cheap negatives yourself before you card the hypothesis

Three greps retire the most tempting false leads in a server module, and each belongs in the settlement as a stated negative:

- **Authorization predicate shape.** If the admin check is an explicit bare-JID allowlist (`config_global_admin_jids:contains(bare_jid)`), then "make my JID look like the service account" is dead. Do not card it.
- **Declared-but-unused constants.** `grep FORM_KEY` / `grep <CONST>`: a disco/serialisation key that is declared and never referenced means there is no publishing path, so there is no leak to chase.
- **Option defaults that packaging never sets.** `grep -r <option_name>` across the repo *and* the debian postinst. A module option defaulting to `{}` while the installer only sets a similarly-named different option means the branch is inert on stock deployments — a config question, not a shipped-code bug.

## 4. Prefer the hypothesis the policy lets you reproduce locally

A policy that accepts "a self-hosted <product> deployment" as a PoC environment converts a server-side source audit into a fully autonomous run: local harness, no target contact, no account, and the finding is still a valid production demonstration. Look for that bullet in the Proof of Concept section before concluding a server target needs credentials.

## 5. Inline the settlement in the card body

The host does not reliably copy `lead_settlement.md` into the research workspace (observed absent on a real run, costing the researcher the whole closure table). Put the closure table, the negative controls and the measured limits **in the card body**, and treat the file as a bonus.

## 6. Card shape that works for a source-pinned audit

- Pin an immutable commit SHA as `source_ref`; record the release branch as `source_ref_branch`.
- Give byte sizes, line counts and sha256 for every file you read, and instruct the harness to load the real file rather than retype it.
- Separate primary hypothesis from fallbacks, and give each one its negative controls in the card (a candidate with no stated control is not falsifiable).
- State plainly which axes are retired with their evidence, so the researcher does not re-run a negative.
