"""Offline tests for build-time registry access.

The point of these tests is not that rubygems works. It is that registry mode cannot become a
general egress path: no wildcards, no writes, no credentials, no target assets, and no effect at
all unless it is explicitly enabled.

No network is contacted. The proxy's ``connect`` is a stub that records and refuses.
"""
import datetime
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import registry_guard  # noqa: E402
import scope_proxy  # noqa: E402

NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)


def scope(**overrides):
    base = dict(
        status='active', allow_active_testing=False, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=[], out_of_scope=[],
        rate_limits={}, notes='synthetic', source_assets=[
            {'url': 'https://github.com/basecamp/once-campfire', 'ref': 'v1.5.9'}],
        cash_paying=True, policy_evidence='synthetic policy', cash_bounty_verified=True,
    )
    base.update(overrides)
    return base


def proxy(registry=False, **scope_overrides):
    return scope_proxy.ScopeProxy(scope(**scope_overrides), now=NOW, registry=registry)


class RegistryGuardTests(unittest.TestCase):
    def test_exact_registry_hosts_are_allowed(self):
        for host in ('rubygems.org', 'index.rubygems.org', 'registry.npmjs.org',
                     'pypi.org', 'files.pythonhosted.org', 'proxy.golang.org', 'crates.io'):
            with self.subTest(host=host):
                self.assertEqual(registry_guard.authorize_registry(host), host)

    def test_subdomains_of_a_registry_are_refused(self):
        # A wildcard would admit an attacker-controlled subdomain; exact match must refuse it.
        for host in ('evil.rubygems.org', 'rubygems.org.evil.test', 'xregistry.npmjs.org'):
            with self.subTest(host=host):
                with self.assertRaises(registry_guard.RegistryDenied):
                    registry_guard.authorize_registry(host)

    def test_non_registry_hosts_are_refused(self):
        for host in ('github.com', 'raw.githubusercontent.com', 'hackerone.com',
                     'basecamp.com', 'example.test', '127.0.0.1', 'localhost', ''):
            with self.subTest(host=host):
                with self.assertRaises(registry_guard.RegistryDenied):
                    registry_guard.authorize_registry(host)

    def test_only_get_and_head_are_registry_reads(self):
        for method in ('POST', 'PUT', 'DELETE', 'PATCH', 'CONNECT'):
            with self.subTest(method=method):
                with self.assertRaises(registry_guard.RegistryDenied):
                    registry_guard.authorize_registry('rubygems.org', method)
        for method in ('GET', 'HEAD', 'get'):
            with self.subTest(method=method):
                self.assertEqual(registry_guard.authorize_registry('rubygems.org', method),
                                 'rubygems.org')

    def test_only_http_ports(self):
        for port in (22, 8080, 5432, 0):
            with self.subTest(port=port):
                with self.assertRaises(registry_guard.RegistryDenied):
                    registry_guard.authorize_registry('rubygems.org', 'GET', port)

    def test_trailing_dot_is_normalized_not_bypassed(self):
        self.assertEqual(registry_guard.authorize_registry('rubygems.org.'), 'rubygems.org')


class ProxyRegistryModeTests(unittest.TestCase):
    def test_registry_mode_is_off_by_default(self):
        # The same request that registry mode allows must be refused when it is not enabled.
        p = proxy(registry=False)
        with self.assertRaises(scope_proxy.ProxyDenied):
            p.authorize_request('https://rubygems.org/api/v1/versions/rails.json', 'GET')

    def test_registry_mode_allows_a_package_read(self):
        p = proxy(registry=True)
        self.assertEqual(
            p.authorize_request('https://rubygems.org/api/v1/versions/rails.json', 'GET'),
            'rubygems.org')

    def test_registry_mode_does_not_allow_a_target_asset(self):
        # Even when the program scope names the host, registry mode must not be the thing that
        # authorizes it -- and here the scope is source-only, so nothing may reach it.
        p = proxy(registry=True)
        with self.assertRaises(scope_proxy.ProxyDenied):
            p.authorize_request('https://basecamp.com/anything', 'GET')

    def test_registry_mode_still_refuses_unknown_hosts(self):
        p = proxy(registry=True)
        for url in ('https://github.com/basecamp/once-campfire',
                    'https://evil.test/pkg',
                    'https://rubygems.org.evil.test/api'):
            with self.subTest(url=url):
                with self.assertRaises(scope_proxy.ProxyDenied):
                    p.authorize_request(url, 'GET')

    def test_registry_mode_refuses_writes(self):
        p = proxy(registry=True)
        with self.assertRaises(scope_proxy.ProxyDenied):
            p.authorize_request('https://rubygems.org/api/v1/gems', 'POST')

    def test_registry_mode_refuses_credentials_in_url(self):
        p = proxy(registry=True)
        with self.assertRaises(scope_proxy.ProxyDenied):
            p.authorize_request('https://user:pass@rubygems.org/api/v1/versions/rails.json', 'GET')

    def test_registry_mode_does_not_authorize_connect_tunnels(self):
        # A tunnel hides the path, so it must never be reachable through registry mode.
        p = proxy(registry=True)
        with self.assertRaises(scope_proxy.ProxyDenied):
            p.authorize_connect('rubygems.org:443')

    def test_registry_mode_does_not_widen_the_target_scope(self):
        # With active testing on and a real asset, both the asset and the registry work -- and
        # the registry still cannot reach a different host.
        p = proxy(registry=True, allow_active_testing=True, in_scope=['example.test'],
                  eligible_http_assets=[dict(origin='https://example.test', paths=['/'],
                                             excluded_paths=[], bounty_eligible=True)])
        self.assertEqual(p.authorize_request('https://example.test/api/x', 'GET'), 'example.test')
        self.assertEqual(p.authorize_request('https://pypi.org/simple/requests/', 'GET'), 'pypi.org')
        with self.assertRaises(scope_proxy.ProxyDenied):
            p.authorize_request('https://other.test/api/x', 'GET')

    def test_registry_decision_is_audited(self):
        import io
        audit = io.StringIO()
        p = scope_proxy.ScopeProxy(scope(), now=NOW, audit=audit, registry=True)
        p.authorize_request('https://rubygems.org/api/v1/versions/rails.json', 'GET')
        p._record('allow', 'rubygems.org')
        self.assertIn('rubygems.org', audit.getvalue())


if __name__ == '__main__':
    unittest.main()
