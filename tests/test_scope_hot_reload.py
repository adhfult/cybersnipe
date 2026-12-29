"""Tests for scope hot-reload.

The proxy used to read its scope once at startup and hold it forever. Publishing a new program's
scope therefore had no effect until a restart, and a Chainlink run was denied every GitHub host
because the proxy was still serving a PortSwigger scope from ninety minutes earlier. These tests
pin the reload behaviour, including the case where the new file is invalid.
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import scope_proxy

NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def scope_for(program, repo):
    return {
        'status': 'inactive', 'allow_active_testing': False, 'program_name': program,
        'program_url': f'https://hackerone.com/{program}',
        'policy_url': 'https://hackerone.com/policy',
        'verified_at': '2026-01-01T11:00:00Z',
        'in_scope': [], 'out_of_scope': [],
        'rate_limits': {'requests_per_second': 0.2}, 'notes': 'synthetic',
        'source_assets': [{'url': f'https://github.com/{repo}', 'ref': 'v1'}],
    }


def build(tmp, program, repo):
    p = Path(tmp) / 'scope.json'
    p.write_text(json.dumps(scope_for(program, repo)), encoding='utf-8')
    return p


def mark_changed(path, proxy):
    # Account for filesystems with coarse timestamp resolution.
    stamp = proxy._watch_stamp + 2_000_000_000
    os.utime(path, ns=(stamp, stamp))


def make_proxy(path):
    scope = json.loads(path.read_text(encoding='utf-8'))
    return scope_proxy.ScopeProxy(
        scope, now=NOW,
        directory_hosts=scope_proxy._directory_hosts(scope, None),
        directory_paths=['/'], watch=path)


def allowed(proxy, url):
    try:
        proxy.authorize_request(url, 'GET')
        return True
    except scope_proxy.ProxyDenied:
        return False


def pin(repo):
    return f'https://raw.githubusercontent.com/{repo}/v1/README.md'


class HotReloadTests(unittest.TestCase):
    def test_publishing_a_new_scope_takes_effect_without_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = build(tmp, 'alpha', 'alpha/app')
            proxy = make_proxy(path)
            self.assertTrue(allowed(proxy, pin('alpha/app')))
            self.assertFalse(allowed(proxy, pin('beta/app')))

            # Publish a different program's scope, as `publish_researcher_scope` does.
            build(tmp, 'beta', 'beta/app')
            mark_changed(path, proxy)

            self.assertTrue(allowed(proxy, pin('beta/app')))
            self.assertFalse(allowed(proxy, pin('alpha/app')))

    def test_unchanged_file_does_not_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = build(tmp, 'alpha', 'alpha/app')
            proxy = make_proxy(path)
            stamp = proxy._watch_stamp
            with mock.patch.object(Path, 'read_text', side_effect=AssertionError('unchanged file reread')):
                self.assertTrue(allowed(proxy, pin('alpha/app')))
            self.assertEqual(proxy._watch_stamp, stamp)

    def test_invalid_scope_keeps_the_previous_one(self):
        # A half-written file must not blank or widen the policy mid-run.
        with tempfile.TemporaryDirectory() as tmp:
            path = build(tmp, 'alpha', 'alpha/app')
            proxy = make_proxy(path)
            self.assertTrue(allowed(proxy, pin('alpha/app')))

            path.write_text('{ not valid json', encoding='utf-8')
            mark_changed(path, proxy)

            # Still the old scope, and still working.
            self.assertTrue(allowed(proxy, pin('alpha/app')))
            self.assertFalse(allowed(proxy, pin('beta/app')))

    def test_scope_missing_a_required_field_keeps_the_previous_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = build(tmp, 'alpha', 'alpha/app')
            proxy = make_proxy(path)
            broken = scope_for('beta', 'beta/app')
            broken.pop('notes')
            path.write_text(json.dumps(broken), encoding='utf-8')
            mark_changed(path, proxy)
            self.assertTrue(allowed(proxy, pin('alpha/app')))
            self.assertFalse(allowed(proxy, pin('beta/app')))

    def test_deleted_file_keeps_the_previous_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = build(tmp, 'alpha', 'alpha/app')
            proxy = make_proxy(path)
            path.unlink()
            self.assertTrue(allowed(proxy, pin('alpha/app')))

    def test_no_watch_path_behaves_as_before(self):
        scope = scope_for('alpha', 'alpha/app')
        proxy = scope_proxy.ScopeProxy(
            scope, now=NOW,
            directory_hosts=scope_proxy._directory_hosts(scope, None),
            directory_paths=['/'])
        self.assertTrue(allowed(proxy, pin('alpha/app')))
        self.assertFalse(allowed(proxy, pin('beta/app')))

    def test_reload_is_audited(self):
        import io
        with tempfile.TemporaryDirectory() as tmp:
            path = build(tmp, 'alpha', 'alpha/app')
            scope = json.loads(path.read_text(encoding='utf-8'))
            audit = io.StringIO()
            proxy = scope_proxy.ScopeProxy(
                scope, now=NOW, audit=audit,
                directory_hosts=scope_proxy._directory_hosts(scope, None),
                directory_paths=['/'], watch=path)
            build(tmp, 'beta', 'beta/app')
            mark_changed(path, proxy)
            self.assertTrue(allowed(proxy, pin('beta/app')))
            self.assertIn('reload', audit.getvalue())


if __name__ == '__main__':
    unittest.main()
