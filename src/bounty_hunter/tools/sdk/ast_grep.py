"""AstGrepSDK: verified ast-grep wrapper (NEVER invokes /usr/bin/sg) + structural regex fallback."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from bounty_hunter.tools.sdk.base import (
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    run_bounded_subprocess,
)

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "third_party",
        "tests",
        "test",
        "spec",
        "fixtures",
        "__pycache__",
        ".venv",
        "venv",
    }
)
MAX_FILE_BYTES = 1_500_000
MAX_HITS_PER_RULE = 40

CONTEXT_RX = re.compile(
    r"acl|authz|authoriz|authoris|permission|access_control|role|tenant|scope|visibility|security",
    re.I,
)


@dataclass(frozen=True)
class AstRule:
    """Dual-mode rule: ast-grep structural pattern + Python fallback regex."""

    id: str
    lang: str
    severity: str
    weight: int
    why: str
    pattern: str
    fallback_rx: str
    extensions: tuple[str, ...]
    cwe: str = ""
    context_boost: bool = True
    text_only: bool = False


AST_GREP_RULES: tuple[AstRule, ...] = (
    # --- AuthZ Fail-Open (Elastic connector & multi-lang) ---
    AstRule(
        id="empty-means-allow",
        lang="python",
        severity="high",
        weight=6,
        why="an empty identity/ACL collection returns allow instead of deny",
        pattern="if not $IDS:\n    return True",
        fallback_rx=r"if\s+(?:not\s+[\w.\[\]'\"()]+|len\([\w.]+\)\s*==\s*0)\s*:\s*\n\s*return\s+True\b",
        extensions=(".py",),
        cwe="CWE-863",
    ),
    AstRule(
        id="empty-acl-list-set",
        lang="python",
        severity="high",
        weight=7,
        why="an access-control list is written from possibly-empty input with no deny fallback",
        pattern="$D.get($K, []) + $A",
        fallback_rx=r"\.get\(\s*['\"][^'\"]+['\"]\s*,\s*\[\s*\]\s*\)\s*\+\s*[\w.]+",
        extensions=(".py",),
        cwe="CWE-284",
    ),
    AstRule(
        id="dls-query-empty-passthrough",
        lang="python",
        severity="high",
        weight=7,
        why="a document-level-security template is handed a list that may be empty (empty terms = unrestricted)",
        pattern="",
        fallback_rx=r'["\'](?:access_control|acl|allowed|identities)["\']\s*:\s*[\w.\[\]]+',
        extensions=(".py",),
        cwe="CWE-863",
        text_only=True,
    ),
    AstRule(
        id="empty-guard-skips-filter",
        lang="python",
        severity="medium",
        weight=5,
        why="a filter is only applied when the collection is non-empty, so empty falls through",
        pattern="if len($IDS) > 0:\n    $BODY",
        fallback_rx=r"if\s+len\([\w.]+\)\s*>\s*0\s*:\s*\n[^\n]{0,120}(?:filter|acl|restrict|query|where)",
        extensions=(".py",),
        cwe="CWE-863",
    ),
    AstRule(
        id="caught-authz-error",
        lang="python",
        severity="medium",
        weight=4,
        why="an authorization failure is swallowed, leaving the request to proceed",
        pattern="try:\n    $CALL\nexcept Exception:\n    pass",
        fallback_rx=r"try\s*:\s*\n[^\n]*(?:auth|acl|perm|check)[^\n]*\n\s*except[^\n]*:\s*\n\s*(?:pass|return\s+True)",
        extensions=(".py",),
        cwe="CWE-390",
    ),
    AstRule(
        id="empty-means-allow-js",
        lang="javascript",
        severity="high",
        weight=6,
        why="an empty collection returns allow instead of deny",
        pattern="if (!$X.length) return true",
        fallback_rx=r"if\s*\(\s*(?:![\w.]+\.length|[\w.]+\.length\s*===?\s*0)\s*\)\s*\{?\s*return\s+true",
        extensions=(".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
        cwe="CWE-863",
    ),
    AstRule(
        id="default-allow-js",
        lang="javascript",
        severity="medium",
        weight=5,
        why="a permission default grants access when the decision value is missing",
        pattern="$X ?? true",
        fallback_rx=r"(?:can[A-Z]\w*|allowed|authorized|permitted|has[A-Z]\w*)\s*(?:\?\?|\|\|)\s*true",
        extensions=(".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
        cwe="CWE-276",
    ),
    AstRule(
        id="empty-means-allow-go",
        lang="go",
        severity="high",
        weight=6,
        why="an empty collection grants instead of denies in Go",
        pattern="if len($X) == 0 {\n    return true\n}",
        fallback_rx=r"if\s+len\([\w.]+\)\s*==\s*0\s*\{\s*\n\s*return\s+true",
        extensions=(".go",),
        cwe="CWE-863",
    ),
    # --- SSRF / Origin / Redirect Bypasses ---
    AstRule(
        id="origin-includes-bypass-ts",
        lang="typescript",
        severity="high",
        weight=7,
        why="origin/host check uses substring includes() which can be bypassed by suffix domains",
        pattern="$ORIGIN.includes($HOST)",
        fallback_rx=r"\b(?:origin|host|hostname|referer)\w*\.includes\(",
        extensions=(".ts", ".tsx", ".js", ".jsx"),
        cwe="CWE-346",
    ),
    AstRule(
        id="redirect-startswith-ts",
        lang="typescript",
        severity="medium",
        weight=6,
        why="redirect URL check uses startsWith() without host boundary enforcement",
        pattern="$URL.startsWith($PREFIX)",
        fallback_rx=r"\b(?:redirect|next|returnUrl|callback)\w*\.startsWith\(",
        extensions=(".ts", ".tsx", ".js", ".jsx"),
        cwe="CWE-601",
    ),
    AstRule(
        id="ssrf-python-requests",
        lang="python",
        severity="medium",
        weight=5,
        why="outbound HTTP fetch with unvalidated URL variable (verify SSRF guard)",
        pattern="requests.get($URL, $$$ARGS)",
        fallback_rx=r"\brequests\.(?:get|post|request)\(\s*[a-zA-Z_][\w.]*",
        extensions=(".py",),
        cwe="CWE-918",
        context_boost=False,
    ),
    # --- AI / ML Huntr Patterns ---
    AstRule(
        id="torch-load-unsafe",
        lang="python",
        severity="critical",
        weight=8,
        why="torch.load() without weights_only=True deserializes arbitrary pickle payloads",
        pattern="torch.load($PATH)",
        fallback_rx=r"\btorch\.load\((?![^)]*weights_only\s*=\s*True)",
        extensions=(".py",),
        cwe="CWE-502",
        context_boost=False,
    ),
    AstRule(
        id="pickle-loads-unsafe",
        lang="python",
        severity="high",
        weight=8,
        why="pickle.load/loads deserializes untrusted bytes into arbitrary Python objects",
        pattern="pickle.loads($DATA)",
        fallback_rx=r"\b(?:c?pickle|dill|cloudpickle|shelve)\.loads?\(",
        extensions=(".py",),
        cwe="CWE-502",
        context_boost=False,
    ),
    AstRule(
        id="yaml-unsafe-load",
        lang="python",
        severity="high",
        weight=7,
        why="yaml.load() without SafeLoader or yaml.unsafe_load() allows arbitrary code execution",
        pattern="yaml.unsafe_load($DATA)",
        fallback_rx=r"\byaml\.(?:unsafe_load|load\((?![^)]*(?:SafeLoader|CSafeLoader)))",
        extensions=(".py",),
        cwe="CWE-502",
        context_boost=False,
    ),
    AstRule(
        id="jinja2-autoescape-false",
        lang="python",
        severity="high",
        weight=7,
        why="Jinja2 Environment with autoescape=False or from_string() risks XSS/SSTI",
        pattern="jinja2.Environment(autoescape=False)",
        fallback_rx=r"Environment\([^)]*autoescape\s*=\s*False|\.from_string\(",
        extensions=(".py",),
        cwe="CWE-1336",
        context_boost=False,
    ),
    AstRule(
        id="huggingface-trust-remote-code",
        lang="python",
        severity="high",
        weight=7,
        why="trust_remote_code=True executes arbitrary Python from downloaded model repos",
        pattern="from_pretrained($MODEL, trust_remote_code=True)",
        fallback_rx=r"trust_remote_code\s*=\s*True",
        extensions=(".py",),
        cwe="CWE-94",
        context_boost=False,
    ),
    # --- Web3 / Solidity & Rust Patterns ---
    AstRule(
        id="solidity-reentrancy-call",
        lang="solidity",
        severity="critical",
        weight=8,
        why="low-level .call{value: ...} before state update (check checks-effects-interactions / ReentrancyGuard)",
        pattern="",
        fallback_rx=r"\.call\s*\{[^}]*value\s*:[^}]*\}\s*\([\s\S]{0,220}?(?:balances|balance|owed|claimed)\[[^\]]+\]\s*(?:=|[-+]=)",
        extensions=(".sol",),
        cwe="CWE-841",
        context_boost=False,
        text_only=True,
    ),
    AstRule(
        id="solidity-tx-origin",
        lang="solidity",
        severity="high",
        weight=7,
        why="tx.origin used for authorization can be phished through malicious contracts",
        pattern="",
        fallback_rx=r"\btx\.origin\b",
        extensions=(".sol",),
        cwe="CWE-477",
        context_boost=False,
        text_only=True,
    ),
    AstRule(
        id="solidity-delegatecall",
        lang="solidity",
        severity="high",
        weight=7,
        why="delegatecall executes target logic in caller storage context",
        pattern="",
        fallback_rx=r"\.delegatecall\(",
        extensions=(".sol",),
        cwe="CWE-829",
        context_boost=False,
        text_only=True,
    ),
    AstRule(
        id="rust-command-injection",
        lang="rust",
        severity="high",
        weight=7,
        why="Command::new(\"sh\") with -c may allow shell command injection",
        pattern='Command::new("sh")',
        fallback_rx=r'Command::new\(\s*"(?:sh|bash|cmd)"\s*\)',
        extensions=(".rs",),
        cwe="CWE-78",
        context_boost=False,
    ),
)


class AstGrepSDK(BaseToolSDK):
    """Typed wrapper around ``ast-grep`` with strict ``/usr/bin/sg`` refusal and regex fallback."""

    tool_name = "ast-grep"
    binary_names = ("ast-grep",)
    forbidden_basenames = ("sg",)
    expected_version_substring = "ast-grep"

    def _run_text_fallback_rule(self, root: Path, rule: AstRule) -> list[ToolFinding]:
        rx = re.compile(rule.fallback_rx, re.M)
        findings: list[ToolFinding] = []
        exts = set(rule.extensions)
        for base, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for name in sorted(files):
                path = Path(base) / name
                if path.suffix.lower() not in exts:
                    continue
                try:
                    if path.stat().st_size > MAX_FILE_BYTES:
                        continue
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                has_ctx = bool(CONTEXT_RX.search(text[:200_000]))
                for m in rx.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    rel = str(path.relative_to(root))
                    snippet = " ".join(m.group(0).split())[:200]
                    score = rule.weight + (2 if rule.context_boost and has_ctx else 0)
                    findings.append(
                        ToolFinding(
                            tool=self.tool_name,
                            rule_id=rule.id,
                            severity=rule.severity,
                            file=rel,
                            line=line_no,
                            message=rule.why,
                            snippet=snippet,
                            cwe=rule.cwe,
                            metadata={"score": score, "lang": rule.lang},
                        )
                    )
                    if len(findings) >= MAX_HITS_PER_RULE:
                        return findings
        return findings

    def scan(
        self,
        root: Path,
        *,
        rules: Optional[Iterable[AstRule]] = None,
        use_fallback: bool = True,
        strict: bool = False,
    ) -> ToolResult:
        root_path = Path(root)
        rule_list = tuple(rules or AST_GREP_RULES)
        binary = self.resolve_binary()
        if not binary and not use_fallback:
            return self._unavailable_result(strict=strict)

        collected: list[ToolFinding] = []
        used_fallback = binary is None
        raw_chunks: list[str] = []

        for rule in rule_list:
            if binary is not None and not rule.text_only and rule.pattern:
                cmd = [
                    binary,
                    "run",
                    "--pattern",
                    rule.pattern,
                    "--lang",
                    rule.lang,
                    "--json=stream",
                    str(root_path),
                ]
                rc, stdout, _stderr, _trunc = run_bounded_subprocess(
                    cmd,
                    timeout=self.timeout,
                    max_output_bytes=self.max_output_bytes,
                    runner=self.runner,
                )
                if rc == 0:
                    raw_chunks.append(stdout)
                    rule_hits = 0
                    for line in stdout.splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            match = json.loads(line)
                        except ValueError:
                            continue
                        fpath = str(match.get("file") or "")
                        start_line = ((match.get("range") or {}).get("start") or {}).get("line")
                        if not fpath or start_line is None:
                            continue
                        rel = (
                            str(Path(fpath).relative_to(root_path))
                            if str(fpath).startswith(str(root_path))
                            else fpath
                        )
                        snippet = " ".join(str(match.get("lines") or match.get("text") or "").split())[:200]
                        collected.append(
                            ToolFinding(
                                tool=self.tool_name,
                                rule_id=rule.id,
                                severity=rule.severity,
                                file=rel,
                                line=int(start_line) + 1,
                                message=rule.why,
                                snippet=snippet,
                                cwe=rule.cwe,
                                metadata={"score": rule.weight, "lang": rule.lang},
                            )
                        )
                        rule_hits += 1
                        if rule_hits >= MAX_HITS_PER_RULE:
                            break
                    continue

            if use_fallback:
                used_fallback = True
                collected.extend(self._run_text_fallback_rule(root_path, rule))

        # Deduplicate adjacent matches of the same rule within 2 lines
        deduped: list[ToolFinding] = []
        for f in sorted(collected, key=lambda x: int(x.metadata.get("score", 0)), reverse=True):
            if any(
                k.file == f.file and k.rule_id == f.rule_id and abs(k.line - f.line) <= 2
                for k in deduped
            ):
                continue
            deduped.append(f)

        return ToolResult(
            tool=self.tool_name,
            ok=True,
            exit_code=0,
            findings=tuple(deduped),
            raw_output="\n".join(raw_chunks)[: self.max_output_bytes],
            used_fallback=used_fallback,
        )
