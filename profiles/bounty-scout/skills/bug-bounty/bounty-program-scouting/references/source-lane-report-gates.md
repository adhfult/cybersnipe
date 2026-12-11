# Pre-report gates for a source lane

Run these two checks before writing a research card for an OSS finding. Each one flips a claim
that a researcher will otherwise build a report on.

## 1. Patched-version / duplicate gate (settle it, don't ask the researcher to)

`https://api.github.com/repos/<owner>/<repo>/compare/<tag>...main` (allowed from the scout sandbox).
Read `status`, `ahead_by`, `behind_by`, `total_commits`.

- `status: "identical"` (or `ahead_by: 0`) means **main is the tag**: there is no `tag..main` diff to
  produce, and no "previously rolled-out patch" exists, so a "where a patch works on the submitted
  version it is a duplicate" clause cannot apply. Say this in the card so the researcher stops asking
  for a diff it can never obtain.
- Verify the policy line you are quoting for a requirement. A prior run cited "line 128 requires a
  diff" when line 128 was the `### Universal Exclusions` heading; wrong line anchors survive across
  ticks and get cited back as fact.

## 2. "Allowlist bypass" needs the parser's fallback read, not just the allowlist

Many CLIs have a *taxonomy* function that classifies input, plus a separate allowlist used inside one
branch. Before reporting a bypass, read the **tail** of the parse function and its URL predicate:

- If the fallback returns something like `{type:'well-known', url: input}` for *any* `http(s)` URL
  off a few excluded hosts, the parser is a classifier, not a boundary — the "would have been
  rejected" claim is false and dies at triage.
- The defensible claim is the **asymmetry across provenance classes**: entries pinned to an immutable
  id (commit/digest obtained out-of-band) vs entries pinned to nothing but a mutable URL that is
  refetched `redirect:'follow'` with no final-origin, scheme or private-address check.

## 3. Payability exclusions to quote on the card

For a source-only case, quote the program's exclusions for resource mapping / malicious upstream
input / hardening-insufficient-fix / third-party content, and make the researcher answer each one.
A reachability-only SSRF write-up is N/A under such wording.

## 4. Cross-case writes

The scout's `/workspace` is *its own* case dir. A pinned tree cannot be vendored into the
researcher's case dir; source crosses only as verbatim comments. If a rewrite of an import block is
needed, a `bounty-scout` card whose `workspace_path` IS the research case dir is the only worker that
can write files there.
