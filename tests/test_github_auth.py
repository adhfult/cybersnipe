"""The GitHub token is attached by the proxy, never handed to the sandbox.

Unauthenticated GitHub search allows 10 requests a minute and the pipeline hit that ceiling, which
is why duplicate checks kept being recorded as incomplete. The token has to be present on the
upstream request but absent from the worker's environment: the sandbox is where untrusted page
content is parsed, so a token there is a token a prompt injection can read out.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import scope_proxy


def head(path='/search/issues?q=x', host='api.github.com', extra=b''):
    return (b'GET https://' + host.encode() + path.encode() + b' HTTP/1.1\r\n'
            b'Host: ' + host.encode() + b'\r\n' + extra + b'User-Agent: probe\r\n\r\n')


class GithubAuthInjectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = Path(self.tmp.name) / 'tok'
        path.write_text('test-token-123\n', encoding='utf-8')
        self._saved = (os.environ.get('GITHUB_TOKEN_FILE'),
                       scope_proxy._GITHUB_TOKEN_CACHE)
        os.environ['GITHUB_TOKEN_FILE'] = str(path)
        scope_proxy._GITHUB_TOKEN_CACHE = None

    def tearDown(self):
        saved_file, saved_cache = self._saved
        if saved_file is None:
            os.environ.pop('GITHUB_TOKEN_FILE', None)
        else:
            os.environ['GITHUB_TOKEN_FILE'] = saved_file
        scope_proxy._GITHUB_TOKEN_CACHE = saved_cache
        self.tmp.cleanup()

    def test_header_added_for_api_github(self):
        out = scope_proxy._with_github_auth(head(), 'api.github.com')
        self.assertIn(b'Authorization: Bearer test-token-123', out)

    def test_header_not_added_for_other_hosts(self):
        for host in ('raw.githubusercontent.com', 'github.com', 'hackerone.com', 'evil.test'):
            out = scope_proxy._with_github_auth(head(host=host), host)
            self.assertNotIn(b'Authorization', out, host)

    def test_client_authorization_is_not_overwritten(self):
        raw = head(extra=b'Authorization: Bearer client-own\r\n')
        out = scope_proxy._with_github_auth(raw, 'api.github.com')
        self.assertIn(b'client-own', out)
        self.assertNotIn(b'test-token-123', out)

    def test_no_token_file_means_no_header(self):
        os.environ['GITHUB_TOKEN_FILE'] = str(Path(self.tmp.name) / 'absent')
        scope_proxy._GITHUB_TOKEN_CACHE = None
        out = scope_proxy._with_github_auth(head(), 'api.github.com')
        self.assertNotIn(b'Authorization', out)

    def test_header_lands_before_blank_line(self):
        out = scope_proxy._with_github_auth(head(), 'api.github.com')
        head_part, _sep, _body = out.partition(b'\r\n\r\n')
        self.assertIn(b'Authorization', head_part)
        self.assertTrue(out.endswith(b'\r\n\r\n'))

    def test_request_line_preserved(self):
        out = scope_proxy._with_github_auth(head(), 'api.github.com')
        self.assertTrue(out.startswith(b'GET https://api.github.com/search/issues?q=x HTTP/1.1'))

    def test_token_is_never_enabled_for_target_assets(self):
        # A target's own API must never receive the GitHub credential.
        out = scope_proxy._with_github_auth(head(host='chain.link'), 'chain.link')
        self.assertNotIn(b'Authorization', out)


if __name__ == '__main__':
    unittest.main()
