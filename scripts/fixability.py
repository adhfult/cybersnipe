"""Can a finding in this repository actually be fixed?

A research run found a real SSRF in Next.js and then could not produce a fix: the guard lived in
`packages/next/src/compiled/@vercel/og/index.node.js`, a prebuilt vendor bundle whose source is a
different repository. Editing a compiled artifact is not a shippable fix, so the run ended with a
PoC and no patch.

That is foreseeable before the run starts. This module scores a pinned repository on whether a
fix is deliverable there, so the Scout can prefer fixable targets and the researcher knows up
front which paths are dead ends.

It reads the tree listing only -- no target contact.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

# Paths that hold generated or vendored code. A patch here is not a fix: the source lives
# elsewhere and the next build overwrites the edit.
_GENERATED = re.compile(
    r"(^|/)(compiled|dist|build|out|vendor|vendored|node_modules|third_party|thirdparty|"
    r"externals|generated|gen|__generated__|\.next|coverage)(/|$)", re.I)

# Files that are machine-produced regardless of directory.
_GENERATED_FILE = re.compile(
    r"(\.min\.js|\.bundle\.js|\.chunk\.js|\.map|\.pb\.go|_pb2\.py|\.generated\.\w+|"
    r"\.g\.dart|\.designer\.cs)$", re.I)

# Languages we can build and test inside the sandbox with the toolchain we ship.
_BUILDABLE = {
    ".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node",
    ".go": "go", ".rb": "ruby", ".php": "php", ".java": "java", ".kt": "kotlin",
    ".rs": "rust", ".c": "c", ".cc": "c", ".cpp": "c", ".h": "c", ".lua": "lua",
}

# Toolchains actually installed in the sandbox image. A language outside this set cannot be
# built or tested here, so a fix cannot be demonstrated -- the run should know that up front.
# python3, node and go ship with the image; ruby was built from source into
# /workspace/toolchains (3.3.6) so Rails/Sinatra targets like Campfire and Discourse can be
# tested rather than merely read. php and java are still absent.
AVAILABLE_TOOLCHAINS = {"python", "node", "go", "ruby"}


def _ext(path: str) -> str:
    match = re.search(r"(\.[A-Za-z0-9]+)$", path)
    return match.group(1).lower() if match else ""


def is_generated(path: str) -> bool:
    """True when a patch to this path would be overwritten by the build."""
    return bool(_GENERATED.search(path) or _GENERATED_FILE.search(path))


def assess_fixability(paths: Iterable[str]) -> dict[str, Any]:
    """Score a repository tree on whether a fix found here can be delivered and proven.

    Returns ``{score, fixable_files, generated_files, languages, buildable, reasons}``.

    ``score`` is 0.0-1.0 and is meant for ranking, not as a gate: a low score means a run is
    likely to end with a PoC and no patch, which is exactly what happened on Next.js.
    """
    fixable, generated, languages = [], [], set()
    for path in paths:
        if not isinstance(path, str) or not path:
            continue
        if is_generated(path):
            generated.append(path)
            continue
        lang = _BUILDABLE.get(_ext(path))
        if lang:
            fixable.append(path)
            languages.add(lang)

    buildable = sorted(languages & AVAILABLE_TOOLCHAINS)
    unbuildable = sorted(languages - AVAILABLE_TOOLCHAINS)

    total = len(fixable) + len(generated)
    # Share of code that is real source rather than generated output.
    source_ratio = (len(fixable) / total) if total else 0.0

    reasons = []
    if not fixable:
        reasons.append('no source files in a language we can build')
    if unbuildable:
        reasons.append(f'needs toolchains not installed: {", ".join(unbuildable)}')
    if not buildable and fixable:
        reasons.append('source present but no buildable toolchain')
    if total and source_ratio < 0.5:
        reasons.append(f'mostly generated code ({len(generated)} of {total} files)')

    score = source_ratio
    if not buildable:
        score *= 0.25
    if not fixable:
        score = 0.0

    return {
        'score': round(score, 3),
        'fixable_files': len(fixable),
        'generated_files': len(generated),
        'languages': sorted(languages),
        'buildable': buildable,
        'unbuildable': unbuildable,
        'reasons': reasons,
    }


def fixability_note(assessment: dict[str, Any]) -> str:
    """One-line human summary for a card body."""
    if assessment.get('score', 0) >= 0.6 and not assessment.get('reasons'):
        return (f"fixable: {assessment['fixable_files']} source files, "
                f"toolchains {', '.join(assessment['buildable']) or 'none'}")
    reasons = '; '.join(assessment.get('reasons') or ['low source ratio'])
    return f"fix risk ({assessment.get('score', 0):.2f}): {reasons}"

def main(argv=None):
    """CLI: assess a repo's tree from a local listing, or fetch it through the scope proxy.

        python3 fixability.py --list tree.txt
        python3 fixability.py --repo owner/name --ref v1.2.3
    """
    import argparse
    import json as _json
    import os
    import sys

    parser = argparse.ArgumentParser(description='Can a finding in this repo be fixed?')
    parser.add_argument('--list', help='file with one path per line')
    parser.add_argument('--repo', help='owner/name')
    parser.add_argument('--ref', help='pinned ref (required with --repo)')
    args = parser.parse_args(argv)

    paths = []
    if args.list:
        try:
            with open(args.list, encoding='utf-8') as fh:
                paths = [line.strip() for line in fh if line.strip()]
        except OSError as exc:
            print(f'cannot read {args.list}: {exc}', file=sys.stderr)
            return 2
    elif args.repo:
        if not args.ref:
            print('--repo requires --ref', file=sys.stderr)
            return 2
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        try:
            import scope_client
        except ImportError as exc:
            print(f'scope_client unavailable: {exc}', file=sys.stderr)
            return 2
        url = (f'https://api.github.com/repos/{args.repo}/git/trees/{args.ref}'
               f'?recursive=1')
        try:
            status, _headers, body = scope_client.get(url)
            data = _json.loads(body.decode('utf-8', 'replace'))
        except Exception as exc:  # noqa: BLE001
            print(f'cannot list tree: {exc}', file=sys.stderr)
            return 2
        if not isinstance(data, dict) or 'tree' not in data:
            print(f'unexpected tree response: {str(data)[:200]}', file=sys.stderr)
            return 2
        if data.get('truncated'):
            print('warning: tree truncated; assessment is partial', file=sys.stderr)
        paths = [item.get('path', '') for item in data['tree']
                 if isinstance(item, dict) and item.get('type') == 'blob']
    else:
        parser.error('one of --list or --repo is required')

    result = assess_fixability(paths)
    result['note'] = fixability_note(result)
    print(_json.dumps(result, indent=2))
    return 0 if result['score'] >= 0.5 else 1


if __name__ == '__main__':
    raise SystemExit(main())
