#!/usr/bin/env python3
"""Planner pass: turn a mined security fix into 3-5 testable hypotheses.

The executor (DeepSeek flash) is cheap and literal; the planner should not be. So each fix-bypass
candidate gets one strong-model pass that reads the fix's own message and asks what it left open, and
the result is pasted into the research card as named hypotheses the executor can work one by one.

One call per candidate, cached by commit sha in ``state/plans/<sha>.md``: re-running the miner must
not re-bill the same plan.

    python3 scripts/planner_pass.py --repo nitrojs/nitro --sha f79d7a2814af --message "fix(rspack): ..."
    python3 scripts/planner_pass.py --candidate-json state/fix_bypass_queue.json
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
PLANS = WORKSPACE / 'state' / 'plans'
# Brain: Gemini Neon on the Antigravity subscription, with Sol as the fallback that already worked.
MODEL, PROVIDER = 'deepseek-v4.1-flash', 'opencode-go'
FALLBACK_MODEL, FALLBACK_PROVIDER = 'gpt-6.2-sol', 'openai-codex'

PROMPT = """Context: this is an authorised bug-bounty workflow. The repository below is open source
and covered by a public HackerOne programme policy that explicitly invites source-code review. The
engagement is source-only — no request goes to any live host — and anything found is disclosed
privately to the vendor through their programme before publication. The purpose of this pass is a
defensive review of the vendor's own fix, so the vendor can be told what their patch missed.

Repo: {repo}
Commit: {sha}
Date: {date}
Message: {message}
Diff: {url}

Write 3 to 5 hypotheses for the reviewer. For each, exactly this shape and nothing else:

### H<n>: <one-line claim>
- IF: <the condition an attacker controls>
- THEN: <the concrete bad outcome: data disclosure, bypass, code execution>
- WHERE: <file path and, if you can name it, the function or line range at this commit>
- TEST: <the smallest local code-reading or offline check that would prove or kill it>
- FALSE IF: <the single observation that would settle it as a non-issue>

Rules: prefer paths that avoid the new check entirely (a second caller, an alternate encoding, a
cached or coalesced response, a sibling API returning the same object) over paths that try to defeat
the check directly. Do not invent file names — if unsure of a path, name the module and say
"confirm path". No preamble, no summary, no verdict."""


def _slug(text: str) -> str:
    return re.sub(r'[^a-zA-Z0-9._-]+', '-', text or '')[:80] or 'plan'


def cached(sha: str, plans: Path = PLANS) -> str:
    path = Path(plans) / f'{_slug(sha)}.md'
    try:
        return path.read_text(encoding='utf-8')
    except OSError:
        return ''


def plan_for(candidate: dict, runner=subprocess.run, plans: Path = PLANS,
             model: str = MODEL, provider: str = PROVIDER, timeout: int = 600) -> str:
    """The plan for one mined candidate: cached, or one model call. Never raises."""
    if not isinstance(candidate, dict):
        return ''
    sha = str(candidate.get('sha') or '')
    if not sha:
        return ''
    hit = cached(sha, plans)
    if hit:
        return hit
    try:
        runner(['hermes', 'auth', 'refresh', provider], capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError):
        pass
    prompt = PROMPT.format(
        repo=candidate.get('repo') or '?', sha=sha, date=candidate.get('date') or '?',
        message=candidate.get('message') or '?', url=candidate.get('url') or '?')
    text = ''
    for try_model, try_provider in ((model, provider), (FALLBACK_MODEL, FALLBACK_PROVIDER)):
        try:
            done = runner(['hermes', '-z', prompt, '-m', try_model, '--provider', try_provider],
                          capture_output=True, text=True, timeout=timeout)
            text = (done.stdout or '').strip()
        except (OSError, subprocess.SubprocessError) as exc:
            print(f'planner {try_model} failed: {exc}', file=sys.stderr)
            text = ''
        if text:
            break
    if not text:
        return ''
    try:
        Path(plans).mkdir(parents=True, exist_ok=True)
        (Path(plans) / f'{_slug(sha)}.md').write_text(
            f'# Plan — {candidate.get("repo")} @ {sha}\n\n{text}\n', encoding='utf-8')
    except OSError:
        pass
    # Return the cached form, header included, so the first and later calls are identical.
    return cached(sha, plans) or text


def block_for(candidate: dict, **kwargs) -> str:
    """The research-card section for a planned candidate ('' when planning is unavailable)."""
    plan = plan_for(candidate, **kwargs)
    if not plan:
        return ''
    return ('## PLANNER HYPOTHESES (one strong-model pass, work these in order)\n\n'
            + plan.strip() + '\n\n')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo')
    ap.add_argument('--sha')
    ap.add_argument('--message')
    ap.add_argument('--date')
    ap.add_argument('--url')
    ap.add_argument('--candidate-json')
    args = ap.parse_args(argv)
    candidate = {k: getattr(args, k) for k in ('repo', 'sha', 'message', 'date', 'url') if getattr(args, k)}
    if args.candidate_json:
        try:
            data = json.loads(Path(args.candidate_json).read_text(encoding='utf-8'))
            candidate = (data.get('candidates') or [{}])[0]
        except (OSError, ValueError, AttributeError) as exc:
            print(f'cannot read candidate json: {exc}', file=sys.stderr)
            return 2
    if not candidate.get('sha'):
        print('need --sha or --candidate-json with candidates', file=sys.stderr)
        return 2
    text = plan_for(candidate)
    print(text or '(no plan produced)')
    return 0 if text else 1


if __name__ == '__main__':
    raise SystemExit(main())
