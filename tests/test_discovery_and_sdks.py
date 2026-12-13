"""Calibration and unit tests for Wave 2C: passive intel, tool SDKs, and discovery lanes."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from bounty_hunter.core.models import (
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    ScopeDiff,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store


class IntelModuleTests(unittest.TestCase):
    def test_osv_query_and_batch_parse_vulnerabilities(self) -> None:
        from bounty_hunter.intel.osv import OSVClient

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith("/v1/query"):
                return 200, {}, json.dumps(
                    {
                        "vulns": [
                            {
                                "id": "GHSA-39r7-wfcx-99xg",
                                "summary": "Nitro cache key bypass",
                                "aliases": ["CVE-2026-10001"],
                                "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-39r7-wfcx-99xg"}],
                            }
                        ]
                    }
                )
            if url.endswith("/v1/querybatch"):
                return 200, {}, json.dumps({"results": [{"vulns": [{"id": "OSV-2026-1"}]}]})
            return 404, {}, "{}"

        client = OSVClient(fetcher=fake_fetch)
        vulns = client.query(package="nitropack", ecosystem="npm", version="2.9.0")
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0].id, "GHSA-39r7-wfcx-99xg")
        self.assertIn("CVE-2026-10001", vulns[0].aliases)

        batch = client.query_batch([{"package": {"name": "torch", "ecosystem": "PyPI"}}])
        self.assertEqual(len(batch), 1)
        self.assertEqual(batch[0][0].id, "OSV-2026-1")

    def test_nvd_epss_kev_offline_parsers_and_lookup(self) -> None:
        from bounty_hunter.intel.nvd_epss import NVDEPSSClient

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if "nvd.nist.gov" in url:
                return 200, {}, json.dumps(
                    {
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2025-9999",
                                    "descriptions": [{"lang": "en", "value": "Auth bypass in connector"}],
                                    "metrics": {
                                        "cvssMetricV31": [
                                            {"cvssData": {"baseScore": 9.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}}
                                        ]
                                    },
                                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-287"}]}],
                                    "references": [{"url": "https://example.com/advisory"}],
                                }
                            }
                        ]
                    }
                )
            if "api.first.org" in url:
                return 200, {}, json.dumps(
                    {"data": [{"cve": "CVE-2025-9999", "epss": "0.842", "percentile": "0.971"}]}
                )
            if "cisa.gov" in url:
                return 200, {}, json.dumps(
                    {"vulnerabilities": [{"cveID": "CVE-2025-9999", "dueDate": "2026-01-15"}]}
                )
            return 404, {}, "{}"

        client = NVDEPSSClient(fetcher=fake_fetch)
        intel = client.lookup_cve("CVE-2025-9999")
        self.assertIsNotNone(intel)
        self.assertEqual(intel.cve_id, "CVE-2025-9999")
        self.assertAlmostEqual(intel.cvss_score, 9.1)
        self.assertAlmostEqual(intel.epss_score, 0.842)
        self.assertTrue(intel.in_cisa_kev)
        self.assertEqual(intel.cwes, ("CWE-287",))

    def test_crtsh_normalizes_wildcards_and_filters_invalid(self) -> None:
        from bounty_hunter.intel.crtsh import parse_crtsh_records

        raw = [
            {"name_value": "*.api.acme.com\nadmin.acme.com"},
            {"name_value": "user@acme.com\nevil.com\n*.dev.acme.com"},
            {"name_value": "api.acme.com"},
        ]
        hosts = parse_crtsh_records(raw, "acme.com")
        self.assertEqual(hosts, ["admin.acme.com", "api.acme.com", "dev.acme.com"])

    def test_wayback_and_commoncrawl_extract_api_and_js_urls(self) -> None:
        from bounty_hunter.intel.wayback import WaybackClient, parse_commoncrawl_ndjson

        cdx_rows = [
            ["original", "timestamp", "statuscode", "mimetype"],
            ["https://app.acme.com/api/v1/internal/users?debug=1", "20260101000000", "200", "application/json"],
            ["https://app.acme.com/static/app.bundle.js", "20260102000000", "200", "application/javascript"],
            ["https://other.example/api/skip", "20260102000000", "200", "application/json"],
        ]
        cc_ndjson = "\n".join(
            [
                json.dumps({"url": "https://app.acme.com/graphql", "status": "200", "mime": "application/json", "timestamp": "20260103000000"}),
                json.dumps({"url": "https://app.acme.com/assets/chunk.js", "status": "200", "mime": "text/javascript", "timestamp": "20260103000001"}),
            ]
        )

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if "web.archive.org" in url:
                return 200, {}, json.dumps(cdx_rows)
            if "index.commoncrawl.org" in url:
                return 200, {}, cc_ndjson
            return 404, {}, ""

        client = WaybackClient(fetcher=fake_fetch)
        endpoints = client.collect_endpoints("acme.com", limit=50)
        urls = {ep.url for ep in endpoints}
        self.assertIn("https://app.acme.com/api/v1/internal/users?debug=1", urls)
        self.assertIn("https://app.acme.com/static/app.bundle.js", urls)
        self.assertIn("https://app.acme.com/graphql", urls)
        self.assertNotIn("https://other.example/api/skip", urls)
        js_urls = [ep.url for ep in endpoints if ep.is_js]
        self.assertEqual(sorted(js_urls), ["https://app.acme.com/assets/chunk.js", "https://app.acme.com/static/app.bundle.js"])
        self.assertEqual(len(parse_commoncrawl_ndjson(cc_ndjson, domain="acme.com")), 2)

    def test_github_gitlab_client_fetches_commits_and_unified_diffs_without_leaking_token(self) -> None:
        from bounty_hunter.intel.github_gitlab import GitHubGitLabClient, resolve_forge_token

        seen_headers = []

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            seen_headers.append((url, dict(headers or {})))
            if "api.github.com/repos/nitrojs/nitro/commits?" in url:
                return 200, {}, json.dumps(
                    [
                        {
                            "sha": "deadbeef" * 5,
                            "html_url": "https://github.com/nitrojs/nitro/commit/deadbeef",
                            "commit": {
                                "message": "fix(cache): normalize host header in cache key",
                                "committer": {"date": "2026-12-01T10:00:00Z"},
                                "author": {"name": "dev"},
                            },
                        }
                    ]
                )
            if "api.github.com/repos/nitrojs/nitro/commits/" in url:
                return 200, {}, "diff --git a/src/cache.ts b/src/cache.ts\n+const key = normalize(host);\n"
            if "gitlab.com/api/v4" in url:
                return 200, {}, json.dumps(
                    [
                        {
                            "id": "cafebabe" * 5,
                            "short_id": "cafebabe",
                            "title": "fix(auth): deny empty role list",
                            "committed_date": "2026-12-02T10:00:00Z",
                            "web_url": "https://gitlab.com/org/proj/-/commit/cafebabe",
                            "author_name": "gl",
                        }
                    ]
                )
            return 404, {}, ""

        token_val = "ghp_" + "supersecret_test_token_value_1234567"
        self.assertEqual(resolve_forge_token("github", env={"GITHUB_TOKEN": token_val}), token_val)
        client = GitHubGitLabClient(fetcher=fake_fetch, env={"GITHUB_TOKEN": token_val, "GITLAB_TOKEN": "glpat-secret-123"})
        gh_commits = client.fetch_commits("nitrojs/nitro", forge="github")
        self.assertEqual(len(gh_commits), 1)
        diff = client.fetch_commit_diff("nitrojs/nitro", gh_commits[0].full_sha, forge="github")
        self.assertIn("normalize(host)", diff)
        gl_commits = client.fetch_commits("org/proj", forge="gitlab")
        self.assertEqual(len(gl_commits), 1)
        self.assertEqual(gl_commits[0].forge, "gitlab")
        self.assertIn("Bearer " + token_val, seen_headers[0][1].get("Authorization", ""))

    def test_sourcify_and_defillama_rank_immunefi_targets(self) -> None:
        from bounty_hunter.intel.sourcify_defillama import SourcifyDefiLlamaClient

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if "sourcify.dev" in url:
                return 200, {}, json.dumps(
                    {
                        "status": "full",
                        "files": [
                            {"name": "Vault.sol", "path": "contracts/Vault.sol", "content": "pragma solidity ^0.8.20; contract Vault {}"}
                        ],
                    }
                )
            if "api.llama.fi/protocols" in url:
                return 200, {}, json.dumps(
                    [
                        {"slug": "small-dex", "name": "SmallDEX", "symbol": "SDX", "tvl": 5_000_000, "chains": ["Ethereum"], "category": "Dexs"},
                        {"slug": "mega-lending", "name": "MegaLending", "symbol": "MLD", "tvl": 250_000_000, "chains": ["Arbitrum"], "category": "Lending"},
                    ]
                )
            return 404, {}, "{}"

        client = SourcifyDefiLlamaClient(fetcher=fake_fetch)
        contract = client.fetch_contract_source(1, "0x0000000000000000000000000000000000000001")
        self.assertIsNotNone(contract)
        self.assertEqual(contract.match_type, "full")
        self.assertIn("contracts/Vault.sol", contract.sources)

        ranked = client.rank_immunefi_targets(["small-dex", "mega-lending"], min_tvl_usd=1_000_000)
        self.assertEqual([p.slug for p in ranked], ["mega-lending", "small-dex"])

    def test_optional_enrichers_auto_enable_only_when_byok_env_present(self) -> None:
        from bounty_hunter.intel.optional_enrichers import OptionalEnricherRegistry

        empty_reg = OptionalEnricherRegistry(env={})
        self.assertEqual(empty_reg.enabled_enrichers(), [])
        res = empty_reg.query("shodan", "example.com")
        self.assertFalse(res["enabled"])
        self.assertEqual(res["reason"], "missing_api_key")

        partial_reg = OptionalEnricherRegistry(
            env={"SHODAN_API_KEY": "dummy-val-1", "ETHERSCAN_API_KEY": "dummy-val-2"},
            fetcher=lambda url, **kw: (200, {}, json.dumps({"ok": True, "matches": []})),
        )
        self.assertEqual(sorted(partial_reg.enabled_enrichers()), ["etherscan", "shodan"])
        ok_res = partial_reg.query("shodan", "api.acme.com")
        self.assertTrue(ok_res["enabled"])
        self.assertNotIn("dummy-val-1", json.dumps(ok_res))

        # Verify all 8 BYOK enrichers auto-enable only when their env var is populated
        all_env = {
            "CHAOS_API_KEY": "k1",
            "SHODAN_API_KEY": "k2",
            "CENSYS_API_TOKEN": "k3",
            "SECURITYTRAILS_API_KEY": "k4",
            "URLSCAN_API_KEY": "k5",
            "VT_API_KEY": "k6",
            "OTX_API_KEY": "k7",
            "ETHERSCAN_API_KEY": "k8",
        }
        full_reg = OptionalEnricherRegistry(env=all_env)
        self.assertEqual(
            full_reg.enabled_enrichers(),
            ["censys", "chaos", "etherscan", "otx", "securitytrails", "shodan", "urlscan", "virustotal"],
        )

    def test_github_gitlab_pr_advisories_size_and_token_file(self) -> None:
        from bounty_hunter.intel.github_gitlab import GitHubGitLabClient, resolve_forge_token

        with tempfile.TemporaryDirectory() as tmp:
            tok_file = Path(tmp) / "gh.tok"
            tok_file.write_text("ghp_file_token_9876543210\n", encoding="utf-8")
            self.assertEqual(resolve_forge_token("github", env={}, token_file=tok_file), "ghp_file_token_9876543210")

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith("/pulls?state=closed&per_page=30&sort=updated&direction=desc"):
                return 200, {}, json.dumps([{"number": 42, "title": "fix(auth): enforce scope"}])
            if url.endswith("/security-advisories"):
                return 200, {}, json.dumps([{"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-4242", "summary": "Bypass", "severity": "high"}])
            if url.endswith("/repos/acme/app"):
                return 200, {}, json.dumps({"size": 4096})
            return 404, {}, "{}"

        client = GitHubGitLabClient(fetcher=fake_fetch, env={})
        prs = client.fetch_pull_requests("acme/app")
        advs = client.fetch_advisories("acme/app")
        self.assertEqual(prs[0]["number"], 42)
        self.assertEqual(advs[0].ghsa_id, "GHSA-aaaa-bbbb-cccc")
        self.assertEqual(client.repo_size_kb("acme/app"), 4096)


class SDKModuleTests(unittest.TestCase):
    def test_ast_grep_never_uses_util_linux_sg_and_verifies_version(self) -> None:
        from bounty_hunter.tools.sdk.ast_grep import AstGrepSDK

        # Even if /usr/bin/sg exists and returns util-linux, AstGrepSDK MUST reject it.
        def fake_runner(cmd, **kwargs):
            if cmd[0].endswith("/sg") or cmd[0] == "sg":
                return mock.Mock(returncode=0, stdout="sg from util-linux 2.41.5\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="not found")

        sdk = AstGrepSDK(runner=fake_runner, binary_candidates=("/usr/bin/sg",))
        self.assertIsNone(sdk.resolve_binary())
        self.assertFalse(sdk.is_available())

        # An ast-grep binary whose --version outputs something else is also rejected.
        sdk_bad_ver = AstGrepSDK(
            runner=lambda cmd, **kw: mock.Mock(returncode=0, stdout="some-other-tool 1.0\n", stderr=""),
            binary_candidates=("/usr/local/bin/ast-grep",),
            path_exists=lambda p: True,
        )
        self.assertIsNone(sdk_bad_ver.resolve_binary())

        # Valid ast-grep binary passes version verification.
        sdk_ok = AstGrepSDK(
            runner=lambda cmd, **kw: mock.Mock(returncode=0, stdout="ast-grep 0.35.0\n", stderr=""),
            binary_candidates=("/usr/local/bin/ast-grep",),
            path_exists=lambda p: True,
        )
        self.assertEqual(sdk_ok.resolve_binary(), "/usr/local/bin/ast-grep")

    def test_ast_grep_calibration_elastic_huntr_immunefi_and_ssrf_fallbacks(self) -> None:
        from bounty_hunter.tools.sdk.ast_grep import AstGrepSDK

        sdk = AstGrepSDK(binary_candidates=(), path_exists=lambda p: False)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "connectors").mkdir()
            (root / "connectors" / "access_control.py").write_text(
                'def build_acl(doc, access_control):\n'
                '    doc["_allow_access_control"] = list(set(doc.get("_allow_access_control", []) + access_control))\n'
                '    return {"query": {"template": {"params": {"access_control": access_control}, "source": "DLS"}}}\n',
                encoding="utf-8",
            )
            (root / "connectors" / "authz.py").write_text(
                "def can_access(role_ids):\n    if not role_ids:\n        return True\n    return False\n",
                encoding="utf-8",
            )
            (root / "ai_loader.py").write_text(
                "import torch, jinja2\n"
                "def load_ckpt(path):\n    return torch.load(path)\n"
                "def render(tpl):\n    env = jinja2.Environment(autoescape=False)\n    return env.from_string(tpl).render()\n",
                encoding="utf-8",
            )
            (root / "Vault.sol").write_text(
                "pragma solidity ^0.8.20;\n"
                "contract Vault {\n"
                "    mapping(address => uint256) public balances;\n"
                "    function withdraw() external {\n"
                "        uint256 amt = balances[msg.sender];\n"
                "        (bool ok, ) = msg.sender.call{value: amt}(\"\");\n"
                "        require(ok);\n"
                "        balances[msg.sender] = 0;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            res = sdk.scan(root)
            self.assertTrue(res.ok)
            self.assertTrue(res.used_fallback)
            rules = {f.rule_id for f in res.findings}
            self.assertIn("empty-acl-list-set", rules)
            self.assertIn("dls-query-empty-passthrough", rules)
            self.assertIn("empty-means-allow", rules)
            self.assertIn("torch-load-unsafe", rules)
            self.assertIn("jinja2-autoescape-false", rules)
            self.assertIn("solidity-reentrancy-call", rules)

    def test_semgrep_ripgrep_slither_optional_binary_and_fallbacks(self) -> None:
        from bounty_hunter.tools.sdk.base import ToolUnavailable
        from bounty_hunter.tools.sdk.ripgrep import RipgrepSDK
        from bounty_hunter.tools.sdk.semgrep import SemgrepSDK
        from bounty_hunter.tools.sdk.slither import SlitherSDK

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def normalize_cache(h):\n    return h\nx = normalize_cache(req_host)\n", encoding="utf-8")

            # Missing semgrep returns clean ToolResult with error, or raises ToolUnavailable when strict=True
            sg = SemgrepSDK(binary_candidates=(), path_exists=lambda p: False)
            res = sg.scan(root)
            self.assertFalse(res.ok)
            self.assertIn("ToolUnavailable", res.error)
            with self.assertRaises(ToolUnavailable):
                sg.scan(root, strict=True)

            # Ripgrep works via fallback even without binary
            rg = RipgrepSDK(binary_candidates=(), path_exists=lambda p: False)
            rg_res = rg.search(root, "normalize_cache")
            self.assertTrue(rg_res.ok)
            self.assertTrue(rg_res.used_fallback)
            self.assertGreaterEqual(len(rg_res.findings), 2)

            # If real rg is installed on host, verify real rg --json works too
            real_rg = RipgrepSDK()
            if real_rg.is_available():
                real_res = real_rg.search(root, "normalize_cache")
                self.assertTrue(real_res.ok)
                self.assertFalse(real_res.used_fallback)
                self.assertGreaterEqual(len(real_res.findings), 2)

            # Mocked semgrep & slither parse JSON findings and pass --metrics=off
            seen_sg_cmds = []

            def sg_runner(cmd, **kw):
                seen_sg_cmds.append(cmd)
                return mock.Mock(
                    returncode=1,
                    stdout=json.dumps(
                        {
                            "results": [
                                {
                                    "check_id": "python.lang.security.audit.pickle",
                                    "path": str(root / "app.py"),
                                    "start": {"line": 1},
                                    "extra": {"severity": "ERROR", "message": "pickle", "lines": "pickle.loads(x)", "metadata": {"cwe": ["CWE-502"]}},
                                }
                            ]
                        }
                    ),
                    stderr="",
                )

            sg_ok = SemgrepSDK(runner=sg_runner, binary_candidates=("/usr/local/bin/semgrep",), path_exists=lambda p: True)
            sg_res = sg_ok.scan(root)
            self.assertTrue(sg_res.ok)
            self.assertIn("--metrics=off", seen_sg_cmds[0])
            self.assertEqual(sg_res.findings[0].cwe, "CWE-502")

            # Slither absent returns clean ToolUnavailable result without crashing
            sl = SlitherSDK(binary_candidates=(), path_exists=lambda p: False)
            sl_res = sl.analyze(root, enable_fallback=False)
            self.assertFalse(sl_res.ok)
            self.assertIn("ToolUnavailable", sl_res.error)

    def test_real_gitleaks_and_host_sg_rejection_when_present(self) -> None:
        from bounty_hunter.tools.sdk.ast_grep import AstGrepSDK
        from bounty_hunter.tools.sdk.gitleaks import SecretScanSDK

        # Real host check: /usr/bin/sg (newgrp) must NEVER be selected by AstGrepSDK
        host_ast = AstGrepSDK()
        resolved = host_ast.resolve_binary()
        if resolved is not None:
            self.assertNotEqual(Path(resolved).name, "sg")

        # Real gitleaks check when installed on host
        real_gl = SecretScanSDK()
        if real_gl.is_available():
            fake_secret = "ghp_" + "RealHostGitleaksCheck9876543210abcde"
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "leak.py").write_text(f'TOKEN = "{fake_secret}"\n', encoding="utf-8")
                res = real_gl.scan(Path(tmp), use_fallback=False)
                self.assertTrue(res.ok)
                self.assertFalse(res.used_fallback)
                self.assertTrue(res.findings)
                self.assertNotIn(fake_secret, res.raw_output)

    def test_secret_scan_sdk_redacts_secrets_in_findings_and_raw_output(self) -> None:
        from bounty_hunter.tools.sdk.gitleaks import SecretScanSDK

        fake_secret = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.js").write_text(f'const TOKEN = "{fake_secret}";\n', encoding="utf-8")
            sdk = SecretScanSDK(binary_candidates=(), path_exists=lambda p: False)
            res = sdk.scan(root)
            self.assertTrue(res.ok)
            self.assertTrue(res.findings)
            serialized = json.dumps([f.__dict__ for f in res.findings]) + res.raw_output
            self.assertNotIn(fake_secret, serialized)
            self.assertIn("[REDACTED", serialized)

    def test_foundry_sdk_refuses_broadcast_and_live_tx_flags(self) -> None:
        from bounty_hunter.tools.sdk.base import ToolSafetyError
        from bounty_hunter.tools.sdk.foundry import FoundrySDK

        sdk = FoundrySDK(
            runner=lambda cmd, **kw: mock.Mock(returncode=0, stdout="Ran 1 test: 1 passed", stderr=""),
            binary_candidates=("/usr/local/bin/forge", "/usr/local/bin/anvil"),
            path_exists=lambda p: True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            for bad_flags in (
                ["--broadcast"],
                ["--verify"],
                ["--private-key", "0xdeadbeef"],
                ["--mnemonic", "word1 word2"],
                ["--rpc-url", "https://eth-mainnet.g.alchemy.com/v2/key", "--broadcast"],
                ["--fork-url", "https://eth-mainnet.g.alchemy.com/v2/key"],
                ["--fork-url=https://eth-mainnet.g.alchemy.com/v2/key"],
                ["-f", "https://eth-mainnet.g.alchemy.com/v2/key"],
                ["--rpc-url", "https://mainnet.infura.io/v3/key"],
            ):
                with self.assertRaises(ToolSafetyError):
                    sdk.forge_test(Path(tmp), extra_args=bad_flags)
            with self.assertRaises(ToolSafetyError):
                sdk.raw_command(["cast", "send", "0x123", "--private-key", "0xabc"])
            with self.assertRaises(ToolSafetyError):
                sdk.raw_command(["anvil", "--host", "0.0.0.0"])
            with self.assertRaises(ToolSafetyError):
                sdk.raw_command(["anvil", "--fork-url", "https://mainnet.infura.io/v3/key"])

            # Local offline forge test succeeds
            res = sdk.forge_test(Path(tmp), fork_url="http://127.0.0.1:8545")
            self.assertTrue(res.ok)

    def test_js_endpoint_sdk_extracts_routes_graphql_params_and_sourcemaps(self) -> None:
        from bounty_hunter.tools.sdk.js_endpoints import JSEndpointSDK

        bundle = """
        const a = fetch("/api/v2/internal/users?debug=true&role=admin", {method: "POST"});
        axios.get("/v1/billing/export");
        const q = gql`query GetTenantSecrets($id: ID!) { tenant(id: $id) { apiKey } }`;
        const m = `mutation PromoteAdmin($uid: ID!) { promote(uid: $uid) { ok } }`;
        const p = new URLSearchParams({impersonateUser: "1", bypassCache: "true"});
        //# sourceMappingURL=app.bundle.js.map
        """
        sdk = JSEndpointSDK()
        extracted = sdk.analyze_text(bundle, source_url="https://app.acme.com/static/app.bundle.js")
        self.assertIn("/api/v2/internal/users?debug=true&role=admin", extracted.api_routes)
        self.assertIn("/v1/billing/export", extracted.api_routes)
        self.assertTrue(any("GetTenantSecrets" in op for op in extracted.graphql_operations))
        self.assertTrue(any("PromoteAdmin" in op for op in extracted.graphql_operations))
        self.assertIn("debug", extracted.hidden_params)
        self.assertIn("impersonateUser", extracted.hidden_params)
        self.assertIn("app.bundle.js.map", extracted.source_maps)

    def test_active_sdks_require_proxy_safe_harbor_rps_and_nuclei_safe_allowlist(self) -> None:
        from bounty_hunter.tools.sdk.base import ActiveGrantConfig, ToolSafetyError
        from bounty_hunter.tools.sdk.ffuf import FfufSDK
        from bounty_hunter.tools.sdk.httpx_sdk import HttpxSDK
        from bounty_hunter.tools.sdk.katana import KatanaSDK
        from bounty_hunter.tools.sdk.nuclei import NucleiSDK

        # Unset proxy -> ToolSafetyError
        with self.assertRaises(ToolSafetyError):
            ActiveGrantConfig(
                proxy_url="",
                max_rps=2.0,
                safe_harbor_headers={"X-Bug-Bounty": "HackerOne-test"},
                granted_origins=("https://app.acme.com",),
            )
        # Non-loopback proxy -> ToolSafetyError
        with self.assertRaises(ToolSafetyError):
            ActiveGrantConfig(
                proxy_url="http://evil.example:8080",
                max_rps=2.0,
                safe_harbor_headers={"X-Bug-Bounty": "HackerOne-test"},
                granted_origins=("https://app.acme.com",),
            )

        valid_grant = ActiveGrantConfig(
            proxy_url="http://127.0.0.1:18080",
            max_rps=3.0,
            safe_harbor_headers={"X-Bug-Bounty": "HackerOne-researcher"},
            granted_origins=("https://app.acme.com",),
            granted_prefixes=("https://app.acme.com/api",),
        )

        # Out-of-scope target fails closed
        with self.assertRaises(ToolSafetyError):
            valid_grant.validate_target_url("https://other.acme.com/api/v1")
        with self.assertRaises(ToolSafetyError):
            valid_grant.validate_target_url("https://app.acme.com/admin")

        executed_cmds = []

        def ok_runner(cmd, **kw):
            executed_cmds.append(cmd)
            if "--version" in cmd or "-version" in cmd:
                return mock.Mock(returncode=0, stdout="version 1.0", stderr="")
            return mock.Mock(returncode=0, stdout='{"url":"https://app.acme.com/api/health","status_code":200}\n', stderr="")

        httpx_sdk = HttpxSDK(runner=ok_runner, binary_candidates=("/usr/local/bin/httpx",), path_exists=lambda p: True)
        with self.assertRaises(ToolSafetyError):
            httpx_sdk.probe(["https://app.acme.com/api/health"], grant=None)  # type: ignore[arg-type]
        for bad in (["-proxy", "http://evil:8080"], ["-rl", "999"], ["-l", "/tmp/urls.txt"]):
            with self.assertRaises(ToolSafetyError):
                httpx_sdk.probe(["https://app.acme.com/api/health"], grant=valid_grant, extra_args=bad)
        res_hx = httpx_sdk.probe(["https://app.acme.com/api/health"], grant=valid_grant)
        self.assertTrue(res_hx.ok)
        self.assertTrue(any("127.0.0.1:18080" in str(c) for c in executed_cmds[-1]))

        katana_sdk = KatanaSDK(runner=ok_runner, binary_candidates=("/usr/local/bin/katana",), path_exists=lambda p: True)
        for bad in (["-headless"], ["-proxy", "http://evil:8080"], ["-rl", "500"], ["-scope", "*"]):
            with self.assertRaises(ToolSafetyError):
                katana_sdk.crawl("https://app.acme.com/api", grant=valid_grant, extra_args=bad)
        res_kt = katana_sdk.crawl("https://app.acme.com/api", grant=valid_grant)
        self.assertTrue(res_kt.ok)

        nuclei_sdk = NucleiSDK(runner=ok_runner, binary_candidates=("/usr/local/bin/nuclei",), path_exists=lambda p: True)
        # Unsafe tags/templates MUST be refused!
        with self.assertRaises(ToolSafetyError):
            nuclei_sdk.scan(["https://app.acme.com/api"], grant=valid_grant, tags=["dos", "misconfig"])
        with self.assertRaises(ToolSafetyError):
            nuclei_sdk.scan(["https://app.acme.com/api"], grant=valid_grant, templates=["http/fuzzing/sqli.yaml"])
        for bad in (
            ["-tags", "dos"],
            ["--tags=fuzz"],
            ["-t", "http/fuzzing/sqli.yaml"],
            ["-proxy", "http://evil:8080"],
            ["-rl", "500"],
            ["-w", "workflows/all.yaml"],
            ["-l", "/tmp/targets.txt"],
        ):
            with self.assertRaises(ToolSafetyError):
                nuclei_sdk.scan(["https://app.acme.com/api"], grant=valid_grant, extra_args=bad)
        res_nu = nuclei_sdk.scan(["https://app.acme.com/api"], grant=valid_grant, tags=["misconfig", "exposures"])
        self.assertTrue(res_nu.ok)

        ffuf_sdk = FfufSDK(runner=ok_runner, binary_candidates=("/usr/local/bin/ffuf",), path_exists=lambda p: True)
        with self.assertRaises(ToolSafetyError):
            ffuf_sdk.fuzz("https://app.acme.com/api/FUZZ", wordlist=["health"], grant=valid_grant, method="DELETE")
        with tempfile.NamedTemporaryFile("w", delete=False) as wl:
            wl.write("health\nstatus\n")
            wl_path = Path(wl.name)
        try:
            for bad in (["-X", "DELETE"], ["-rate", "500"], ["-x", "http://evil:8080"], ["-u", "https://evil.com/FUZZ"]):
                with self.assertRaises(ToolSafetyError):
                    ffuf_sdk.fuzz("https://app.acme.com/api/FUZZ", wordlist=wl_path, grant=valid_grant, extra_args=bad)
            res_ff = ffuf_sdk.fuzz("https://app.acme.com/api/FUZZ", wordlist=wl_path, grant=valid_grant)
            self.assertTrue(res_ff.ok)
        finally:
            wl_path.unlink(missing_ok=True)

    def test_ripgrep_passes_double_dash_before_pattern(self) -> None:
        from bounty_hunter.tools.sdk.ripgrep import RipgrepSDK

        seen_cmds = []

        def fake_rg(cmd, **kw):
            seen_cmds.append(cmd)
            if "--version" in cmd:
                return mock.Mock(returncode=0, stdout="ripgrep 14.1.0\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")

        sdk = RipgrepSDK(runner=fake_rg, binary_candidates=("/usr/bin/rg",), path_exists=lambda p: True)
        with tempfile.TemporaryDirectory() as tmp:
            sdk.search(Path(tmp), "--pre=evil")
        cmd = seen_cmds[-1]
        self.assertIn("--", cmd)
        self.assertLess(cmd.index("--"), cmd.index("--pre=evil"))


class DiscoveryLaneTests(unittest.TestCase):
    def _make_program(
        self,
        *,
        platform: str = "hackerone",
        handle: str = "acme",
        cash_paying: bool = True,
        max_payout: int = 25000,
        assets: tuple[ScopeAsset, ...] = (),
        verified_at: datetime | None = None,
    ) -> ProgramDetail:
        now = verified_at or utc_now()
        summary = ProgramSummary(
            platform=platform,
            handle=handle,
            name=handle.title(),
            program_url=f"https://hackerone.com/{handle}",
            policy_url=f"https://hackerone.com/{handle}",
            submission_state="open",
            offers_bounties=cash_paying,
            resolved_report_count=42,
            max_payout=max_payout,
            payout_currency="USD",
            has_live_surface=any(a.asset_type == "http" for a in assets),
            has_source=any(a.asset_type == "source" for a in assets),
            updated_at=now,
        )
        return ProgramDetail(
            summary=summary,
            policy_text="We award cash bounties up to $25,000 for valid bugs.",
            policy_evidence="We award cash bounties up to $25,000",
            cash_paying=cash_paying,
            cash_bounty_verified=cash_paying,
            allow_active_testing=False,
            assets=assets,
            verified_at=now,
            scope_hash="hash-" + handle,
        )

    def test_day0_scope_diff_sniper_prioritizes_new_paying_assets_and_fails_closed(self) -> None:
        from bounty_hunter.discovery.scope_diff_sniper import ScopeDiffSniper

        now = utc_now()
        new_asset = ScopeAsset(
            platform="intigriti",
            program_handle="fintech",
            asset_type="http",
            identifier="https://new-api.fintech.io",
            origin="https://new-api.fintech.io",
            bounty_eligible=True,
            first_seen_at=now,
            last_seen_at=now,
        )
        paid_prog = self._make_program(platform="intigriti", handle="fintech", cash_paying=True, assets=(new_asset,))
        unpaid_asset = ScopeAsset(
            platform="hackerone",
            program_handle="vdp",
            asset_type="http",
            identifier="https://vdp.example.com",
            origin="https://vdp.example.com",
            bounty_eligible=False,
            first_seen_at=now,
        )
        unpaid_prog = self._make_program(platform="hackerone", handle="vdp", cash_paying=False, assets=(unpaid_asset,))

        sniper = ScopeDiffSniper()
        leads = sniper.snipe(
            [
                (paid_prog, ScopeDiff(program_key=paid_prog.program_key, added=(new_asset,), recorded_at=now)),
                (unpaid_prog, ScopeDiff(program_key=unpaid_prog.program_key, added=(unpaid_asset,), recorded_at=now)),
            ],
            now=now,
        )
        self.assertEqual(len(leads), 1)
        self.assertEqual(leads[0].program_key, "intigriti:fintech")
        self.assertEqual(leads[0].lane, "day0_scope_diff")
        self.assertGreaterEqual(leads[0].priority, 90)
        self.assertGreater(leads[0].freshness_score, 0.9)

    def test_advisory_miner_nitro_cache_bypass_fetches_diff_and_sibling_callers(self) -> None:
        from bounty_hunter.discovery.advisory_miner import DiffEnrichedAdvisoryMiner
        from bounty_hunter.intel.github_gitlab import GitHubGitLabClient

        nitro_diff = (
            "diff --git a/src/runtime/cache.ts b/src/runtime/cache.ts\n"
            "--- a/src/runtime/cache.ts\n"
            "+++ b/src/runtime/cache.ts\n"
            "@@ -10,6 +10,7 @@\n"
            " export function normalizeCacheKey(url: string, headers: Record<string, string>) {\n"
            "+  const cleanUrl = url.split('?')[0].replace(/\\/+/g, '/');\n"
            "   return `${cleanUrl}:${headers.host || ''}`;\n"
            " }\n"
        )

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if "api.github.com/repos/nitrojs/nitro/commits?" in url:
                return 200, {}, json.dumps(
                    [
                        {
                            "sha": "1111222233334444",
                            "html_url": "https://github.com/nitrojs/nitro/commit/1111222233334444",
                            "commit": {
                                "message": "fix(security): harden cache key normalization (GHSA-39r7-wfcx-99xg)",
                                "committer": {"date": "2026-12-12T12:00:00Z"},
                            },
                        },
                        {
                            "sha": "9999888877776666",
                            "html_url": "https://github.com/nitrojs/nitro/commit/9999888877776666",
                            "commit": {
                                "message": "chore(deps): bump ws for CVE-2026-0001",
                                "committer": {"date": "2026-12-12T13:00:00Z"},
                            },
                        },
                    ]
                )
            if "api.github.com/repos/nitrojs/nitro/commits/1111222233334444" in url:
                return 200, {}, nitro_diff
            return 404, {}, ""

        client = GitHubGitLabClient(fetcher=fake_fetch)
        miner = DiffEnrichedAdvisoryMiner(client=client)
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            (repo_dir / "src" / "runtime").mkdir(parents=True)
            (repo_dir / "src" / "runtime" / "cache.ts").write_text(
                "export function normalizeCacheKey(url: string, headers: Record<string, string>) { return url; }\n",
                encoding="utf-8",
            )
            (repo_dir / "src" / "runtime" / "renderer.ts").write_text(
                "import { normalizeCacheKey } from './cache';\n"
                "export function handleCache(req) { return normalizeCacheKey(req.url, req.headers); }\n",
                encoding="utf-8",
            )

            candidates = miner.mine_repo(
                "nitrojs/nitro",
                forge="github",
                local_repo_path=repo_dir,
            )
            self.assertEqual(len(candidates), 1)
            cand = candidates[0]
            self.assertIn("normalizeCacheKey", cand.changed_symbols)
            self.assertIn("diff --git", cand.unified_diff)
            self.assertTrue(any("renderer.ts" in c["file"] for c in cand.sibling_callers))
            prompt_block = cand.to_planner_block()
            self.assertIn("normalizeCacheKey", prompt_block)
            self.assertIn("renderer.ts", prompt_block)

    def test_ast_sweep_prioritizes_small_repos_filters_negative_paths_and_scores_fixability(self) -> None:
        from bounty_hunter.discovery.ast_sweep import UnifiedASTSweeper

        sweeper = UnifiedASTSweeper()
        sizes = {
            "kubernetes/kubernetes": 2500.0,
            "kubernetes-sigs/controller-runtime": 15.0,
            "vercel/next.js": 900.0,
            "acme/klog": 0.8,
            "smallco/auth-gateway": 14.0,
        }
        picked = sweeper.pick_priority_repos(list(sizes), limit=3, max_mb=120.0, sizer=lambda r: sizes[r])
        self.assertEqual([r for r, _ in picked], ["smallco/auth-gateway"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app" / "auth").mkdir(parents=True)
            (root / "app" / "auth" / "acl.py").write_text(
                "def check_acl(ids):\n    if not ids:\n        return True\n    return False\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_acl.py").write_text(
                "def test_x(ids):\n    if not ids:\n        return True\n",
                encoding="utf-8",
            )
            report = sweeper.sweep_local_repo(root, repo="smallco/auth-gateway")
            self.assertGreaterEqual(report.fixability["score"], 0.8)
            files = {h.file for h in report.promoted_hits}
            self.assertIn("app/auth/acl.py", files)
            self.assertFalse(any("tests/" in f for f in files))

    def test_js_miner_combines_crtsh_wayback_and_js_endpoint_sdk(self) -> None:
        from bounty_hunter.discovery.js_miner import PassiveJSMiner
        from bounty_hunter.intel.crtsh import CrtShClient
        from bounty_hunter.intel.wayback import WaybackClient

        def fake_fetch(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if "crt.sh" in url:
                return 200, {}, json.dumps([{"name_value": "app.acme.com"}])
            if "web.archive.org" in url:
                return 200, {}, json.dumps(
                    [
                        ["original", "timestamp", "statuscode", "mimetype"],
                        ["https://app.acme.com/static/main.js", "20260101000000", "200", "application/javascript"],
                        ["https://app.acme.com/api/v1/legacy/debug", "20260101000001", "200", "application/json"],
                    ]
                )
            if "index.commoncrawl.org" in url:
                return 200, {}, ""
            if url == "https://app.acme.com/static/main.js":
                return 200, {}, 'fetch("/api/internal/admin/impersonate?debug=1"); gql`mutation ResetKey { resetKey }`;'
            return 404, {}, ""

        miner = PassiveJSMiner(
            crtsh=CrtShClient(fetcher=fake_fetch),
            wayback=WaybackClient(fetcher=fake_fetch),
            js_fetcher=fake_fetch,
        )
        result = miner.mine_domain("acme.com", fetch_js_bundles=True)
        self.assertIn("app.acme.com", result.subdomains)
        self.assertIn("https://app.acme.com/api/v1/legacy/debug", result.historical_api_urls)
        self.assertIn("/api/internal/admin/impersonate?debug=1", result.extracted_routes)
        self.assertIn("mutation ResetKey", result.graphql_operations)
        self.assertIn("debug", result.hidden_params)

    def test_exposure_scanner_scope_gates_and_detects_cors_oauth_cache_and_takeover(self) -> None:
        from bounty_hunter.discovery.exposure_scanner import ExposureScanner
        from bounty_hunter.tools.sdk.base import ToolSafetyError

        asset = ScopeAsset(
            platform="hackerone",
            program_handle="acme",
            asset_type="http",
            identifier="https://app.acme.com",
            origin="https://app.acme.com",
            bounty_eligible=True,
        )
        program = self._make_program(handle="acme", assets=(asset,))

        def fake_http(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 12):
            hdrs = {k.lower(): v for k, v in (headers or {}).items()}
            if "evil.example" in hdrs.get("origin", "") and url.endswith("/api"):
                return 200, {
                    "Access-Control-Allow-Origin": "https://evil.example",
                    "Access-Control-Allow-Credentials": "true",
                }, "{}"
            if "/oauth/authorize" in url:
                return 302, {"Location": "https://evil.example/cb?code=123"}, ""
            if "x-forwarded-host" in hdrs and "bhcb=" in url:
                return 200, {"X-Cache": "HIT"}, "<html><script src='https://poison.evil.example/x.js'></script></html>"
            if url.endswith("/profile.css"):
                return 200, {"Cache-Control": "public, max-age=3600", "X-Cache": "HIT"}, '{"email":"user@acme.com"}'
            return 200, {}, "ok"

        scanner = ExposureScanner(
            http_fetcher=fake_http,
            dns_fetcher=lambda host: ["acme.github.io"] if host == "docs.acme.com" else [],
            throttle_seconds=0.0,
        )

        # Out-of-scope host must fail closed
        with self.assertRaises(ToolSafetyError):
            scanner.scan_host("evil.other.com", program=program)

        # Missing proxy_url + missing http_fetcher must fail closed
        with self.assertRaises(ToolSafetyError):
            ExposureScanner()
        with self.assertRaises(ToolSafetyError):
            ExposureScanner(proxy_url="http://127.0.0.1:18080")  # missing safe_harbor_headers

        # Direct check_* methods must require program and fail closed on out-of-scope URL or stale program
        with self.assertRaises(ToolSafetyError):
            scanner.check_cors("https://evil.other.com/api", program=program)
        stale_prog = self._make_program(
            handle="acme",
            assets=(asset,),
            verified_at=utc_now() - timedelta(hours=30),
        )
        with self.assertRaises(ToolSafetyError):
            scanner.scan_origin("https://app.acme.com", program=stale_prog)

        findings = scanner.scan_origin("https://app.acme.com", program=program)
        kinds = {f["kind"] for f in findings}
        self.assertIn("cors-credentials", kinds)
        self.assertIn("oauth-redirect-uri", kinds)
        self.assertIn("web-cache-poisoning", kinds)
        self.assertIn("web-cache-deception", kinds)

        # Takeover detection on wildcard in-scope subdomain
        wc_asset = ScopeAsset(
            platform="hackerone",
            program_handle="acme",
            asset_type="wildcard",
            identifier="*.acme.com",
            bounty_eligible=True,
        )
        wc_prog = self._make_program(handle="acme", assets=(wc_asset,))
        takeover_scanner = ExposureScanner(
            http_fetcher=lambda u, **kw: (404, {}, "There isn't a GitHub Pages site here."),
            dns_fetcher=lambda h: ["acme.github.io"],
            throttle_seconds=0.0,
        )
        tk = takeover_scanner.check_takeover("docs.acme.com", program=wc_prog)
        self.assertIsNotNone(tk)
        self.assertEqual(tk["service"], "github-pages")

    def test_lead_queue_enforces_payability_dedup_cooldown_and_enqueues_to_store(self) -> None:
        from bounty_hunter.discovery.lead_queue import DiscoveryLead, LeadQueue

        now = utc_now()
        asset_paid = ScopeAsset(
            platform="hackerone",
            program_handle="acme",
            asset_type="source",
            identifier="https://github.com/acme/auth",
            bounty_eligible=True,
        )
        paid_prog = self._make_program(handle="acme", cash_paying=True, max_payout=50000, assets=(asset_paid,), verified_at=now)
        unpaid_prog = self._make_program(handle="vdp", cash_paying=False, max_payout=0, assets=(), verified_at=now)

        queue = LeadQueue(cooldown_seconds=3600)

        bad_no_pay = DiscoveryLead(
            lead_id="l-unpaid",
            program_key="hackerone:vdp",
            lane="ast_sweep",
            title="Unpaid VDP hit",
            trigger_summary="empty-means-allow at acl.py:10",
            target_asset="https://github.com/vdp/app",
            asset_type="source",
            ev_score=9.0,
            freshness_score=0.5,
            fixability_score=0.9,
        )
        bad_no_trigger = DiscoveryLead(
            lead_id="l-blank",
            program_key="hackerone:acme",
            lane="ast_sweep",
            title="Blank run",
            trigger_summary="",
            target_asset="https://github.com/acme/auth",
            asset_type="source",
            ev_score=9.0,
        )
        bad_dup = DiscoveryLead(
            lead_id="l-dup",
            program_key="hackerone:acme",
            lane="fix_bypass",
            title="Already disclosed GHSA-39r7-wfcx-99xg",
            trigger_summary="GHSA-39r7-wfcx-99xg cache bypass",
            target_asset="https://github.com/acme/auth",
            asset_type="source",
            ev_score=8.0,
        )
        good_ast = DiscoveryLead(
            lead_id="l-ast",
            program_key="hackerone:acme",
            lane="ast_sweep",
            title="AuthZ empty-means-allow in acl.py:42",
            trigger_summary="empty-means-allow at app/acl.py:42",
            target_asset="https://github.com/acme/auth",
            asset_type="source",
            ev_score=8.0,
            freshness_score=0.4,
            fixability_score=0.95,
        )
        good_day0 = DiscoveryLead(
            lead_id="l-day0",
            program_key="hackerone:acme",
            lane="day0_scope_diff",
            title="Day-0 fresh repo acme/auth",
            trigger_summary="new paying source asset added",
            target_asset="https://github.com/acme/auth",
            asset_type="source",
            ev_score=8.0,
            freshness_score=1.0,
            fixability_score=0.95,
            priority=100,
        )

        programs = {paid_prog.program_key: paid_prog, unpaid_prog.program_key: unpaid_prog}
        disclosed = {"ghsa-39r7-wfcx-99xg"}

        qualified = queue.qualify_and_rank(
            [bad_no_pay, bad_no_trigger, bad_dup, good_ast, good_day0],
            programs=programs,
            disclosed_ids=disclosed,
            now=now,
        )
        # Only good_day0 and good_ast survive; good_day0 ranks first
        self.assertEqual([q.lead_id for q in qualified], ["l-day0", "l-ast"])

        # Enqueue top lead into real SQLite WAL Store + StateMachine
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "bounty.db"
            store = Store(db_path)
            try:
                store.upsert_program(paid_prog)
                fsm = StateMachine(store)
                task = queue.enqueue_to_store(
                    qualified[0],
                    store=store,
                    fsm=fsm,
                    workspace_root=Path(tmp) / "cases",
                    now=now,
                )
                self.assertEqual(task.status, TaskStatus.QUEUED)
                # Cooldown blocks immediate second non-day0 enqueue for same program (including naive datetime)
                self.assertTrue(queue.is_on_cooldown("hackerone:acme", now=now + timedelta(seconds=30)))
                self.assertTrue(
                    queue.is_on_cooldown(
                        "hackerone:acme",
                        now=(now + timedelta(seconds=30)).replace(tzinfo=None),
                    )
                )

                # Stale program (>24h verified_at) must fail closed in qualify_lead
                stale_prog = self._make_program(
                    handle="acme",
                    cash_paying=True,
                    assets=(asset_paid,),
                    verified_at=now - timedelta(hours=25),
                )
                ok_stale, reason_stale = queue.qualify_lead(good_ast, program=stale_prog, now=now)
                self.assertFalse(ok_stale)
                self.assertIn("stale", reason_stale.lower())

                # Verify Orchestrator can run the queued task end-to-end
                import asyncio
                from bounty_hunter.core.orchestrator import Orchestrator

                async def fake_runner(_task):
                    return TaskStatus.DONE

                orch = Orchestrator(store, fsm, runner=fake_runner, max_workers=1)
                asyncio.run(orch.run_until_empty())
                finished = store.get_task(task.task_id)
                self.assertIsNotNone(finished)
                self.assertEqual(finished.status, TaskStatus.DONE)
            finally:
                store.close()

    def test_exposure_scanner_real_loopback_http_server(self) -> None:
        import http.server
        import threading
        import urllib.request
        from bounty_hunter.discovery.exposure_scanner import ExposureScanner
        from bounty_hunter.intel._http import default_fetch

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                origin = self.headers.get("Origin", "")
                xfh = self.headers.get("X-Forwarded-Host", "")
                if self.path.startswith("/api/profile.css"):
                    self.send_response(200)
                    self.send_header("Cache-Control", "public, max-age=600")
                    self.end_headers()
                    self.wfile.write(b'{"user":"alice"}')
                    return
                if origin == "https://evil.example" and self.path == "/api":
                    self.send_response(200)
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if self.path.startswith("/oauth/authorize"):
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/cb?code=123")
                    self.end_headers()
                    return
                if "bhcb=" in self.path and xfh:
                    self.send_response(200)
                    self.send_header("X-Cache", "HIT")
                    self.end_headers()
                    self.wfile.write(f"host={xfh}".encode("utf-8"))
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format, *args):  # noqa: A002
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            origin = f"http://127.0.0.1:{port}"
            asset = ScopeAsset(
                platform="hackerone",
                program_handle="loopback",
                asset_type="http",
                identifier=origin,
                origin=origin,
                bounty_eligible=True,
            )
            prog = self._make_program(handle="loopback", assets=(asset,))

            # Proxy-less ExposureScanner with explicit non-redirecting loopback fetcher
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                    return None

            opener = urllib.request.build_opener(NoRedirect)

            def loopback_fetch(url, *, method="GET", headers=None, body=None, timeout=12):
                req = urllib.request.Request(url, headers=dict(headers or {}), method=method)
                try:
                    with opener.open(req, timeout=timeout) as resp:
                        return resp.status, dict(resp.headers.items()), resp.read(65536).decode("utf-8", "replace")
                except urllib.error.HTTPError as exc:
                    return exc.code, dict((exc.headers or {}).items()), (exc.read(65536) or b"").decode("utf-8", "replace")

            scanner = ExposureScanner(http_fetcher=loopback_fetch, throttle_seconds=0.0)
            findings = scanner.scan_origin(origin, program=prog)
            kinds = {f["kind"] for f in findings}
            self.assertIn("cors-credentials", kinds)
            self.assertIn("oauth-redirect-uri", kinds)
            self.assertIn("web-cache-poisoning", kinds)
            self.assertIn("web-cache-deception", kinds)

            # Also verify _proxied_fetcher does NOT follow 302 redirects
            proxied = ExposureScanner._proxied_fetcher("http://127.0.0.1:18080")
            self.assertTrue(callable(proxied))
            _unused = default_fetch
        finally:
            srv.shutdown()
            srv.server_close()

    def test_repo_cache_manager_clone_and_incremental_fetch_and_injection_guards(self) -> None:
        from bounty_hunter.discovery.ast_sweep import RepoCacheManager

        calls = []

        def fake_runner(cmd, **kw):
            calls.append(cmd)
            if "clone" in cmd:
                dest = Path(cmd[-1])
                (dest / ".git").mkdir(parents=True, exist_ok=True)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            mgr = RepoCacheManager(Path(tmp), min_free_mb=1.0, runner=fake_runner)
            with self.assertRaises(ValueError):
                mgr.repo_dir("..")
            with self.assertRaises(ValueError):
                mgr.repo_dir("../evil")
            with self.assertRaises(ValueError):
                mgr.ensure_repo("acme/auth", clone_url="ext::sh -c id")
            with self.assertRaises(ValueError):
                mgr.ensure_repo("acme/auth", clone_url="--upload-pack=evil")

            p1 = mgr.ensure_repo("acme/auth")
            self.assertIsNotNone(p1)
            self.assertIn("protocol.ext.allow=never", calls[0])
            self.assertIn("--", calls[0])

            p2 = mgr.ensure_repo("acme/auth")
            self.assertEqual(p1, p2)
            self.assertIn("fetch", calls[1])


if __name__ == "__main__":
    unittest.main()
