---
name: hackerone-submission-gate
description: Use before any HackerOne submission. Every gate must pass; none may be skipped.
---

# HackerOne submission gate

A submission is irreversible in the ways that matter: it consumes a trial report, it can be
marked duplicate, and it is visible to the program. Treat every gate below as blocking.

## 0. Never invent success

Do not report a submission because:
- the form was filled,
- the Submit button was clicked,
- a heartbeat or spinner appeared,
- the page navigated somewhere.

A submission is confirmed **only** by opening the canonical report page and reading back its
report id, status, title, severity, and attachments. If you cannot read those back, the result is
`status=unknown`, not `submitted`.

## 1. Revalidate the packet

Run `scripts/pipeline_guard.py` against the case. It must exit zero. It checks:

- the asset is inside the verified scope and not excluded,
- `finding.json`, `report.md`, `reproduction.md`, and `evidence/` all exist and are real,
- every evidence path is relative and stays inside the finding directory,
- a passing independent review exists (`review.json`, verdict pass),
- `submission.json` is absent or its status is exactly `draft`.

A nonzero exit means stop. Do not work around it, do not hand-edit the packet to satisfy it.

## 2. Confirm the target is still current

- The affected version/branch is the one the program currently ships.
- The program is still accepting submissions (`submission_state` is open, not paused).
- The policy has not changed since `verified_at` — re-read it if the scope is older than 24 hours.

## 3. Duplicate and submission state

- Search the program's disclosed reports for the same issue.
- Check whether a report for this finding already exists in this case.
- Check `submission.json` for an `attempted_at` marker. If one exists, **stop**: a previous
  attempt's outcome is unknown, and retrying may create a second report.

## 4. Authentication, in the exact browser that will submit

Named browser sessions are profile-scoped and may be ephemeral. Verify the session is
authenticated *in the browser that will perform the submission* by loading the program page and
confirming the logged-in state. A login in another profile does not count. Never assume.

If authentication, CAPTCHA, Cloudflare, or 2FA blocks you: stop and record
`blocker.kind=submission_only_human_action`. That is the one legitimate human handoff. Do not
attempt to solve the challenge, enter a code, or guess a credential.

## 5. Owner approval for every public submission

Stop before submission. Require independent review and fresh, explicit owner approval for this
exact report, recipient and action. Changes invalidate the decision. A missing decision blocks submission.

If HackerOne warns that submitting consumes a trial report, **stop before Submit** and record
`blocker.kind=trial_report_approval` with the program, severity, and exact action needed. Approval
for one report never authorizes another; ask again for each.

## 6. Submit exactly once

- Fill the official form from the validated packet.
- Upload only the reviewed, redacted evidence.
- Validate the form.
- Click Submit **once**.

Never retry automatically. An ambiguous result (timeout, error page, unclear navigation) is
`status=unknown` — record it and block. Do not click again.

## 7. Verify and record

After submitting, open the canonical report page and record in `submission.json`:

- `status=submitted`
- `submitted_at`
- `report_url`
- `report_id`, `title`, `severity`, attachment count
- confirmation that exactly **one** report was created

If any of those cannot be confirmed, the status stays `unknown` and the card blocks.

## 8. Never

- Never create an account.
- Never type a password, CAPTCHA solution, verification code, or payment detail.
- Never bypass verification or a bot check.
- Never switch to email or another reporting channel without explicit approval.
- Never submit a report whose review verdict is not a genuine pass.
