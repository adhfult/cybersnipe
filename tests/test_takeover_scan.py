"""Tests for the subdomain-takeover lane.

A takeover claim is binary: dangling CNAME to an unclaimed service, or it is nothing. False
positives here are worse than misses — a bogus filing burns signal on the owner's account — so the
tests insist that a live page under a fingerprinted CNAME is NOT reported.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import takeover_scan as ts


class FingerprintTests(unittest.TestCase):
    def test_known_services_are_recognised(self):
        self.assertEqual(ts.fingerprint('acme.github.io')[0], 'github-pages')
        self.assertEqual(ts.fingerprint('acme.herokuapp.com')[0], 'heroku')
        self.assertEqual(ts.fingerprint('bucket.s3.eu-west-1.amazonaws.com')[0], 's3')

    def test_unknown_cname_is_ignored(self):
        self.assertEqual(ts.fingerprint('internal.acme.com'), (None, None))


class CheckTests(unittest.TestCase):
    def test_dangling_service_page_is_a_candidate(self):
        with mock.patch.object(ts, 'cname_chain', return_value=['acme.github.io']), \
             mock.patch.object(ts, 'http_probe',
                               return_value=(404, "<h1>There isn't a GitHub Pages site here.</h1>")):
            hit = ts.check('docs.acme.com')
        self.assertEqual(hit['service'], 'github-pages')
        self.assertIn('GitHub Pages', hit['evidence'])

    def test_live_page_under_a_fingerprinted_cname_is_not_reported(self):
        with mock.patch.object(ts, 'cname_chain', return_value=['acme.github.io']), \
             mock.patch.object(ts, 'http_probe', return_value=(200, '<html>Welcome to our docs</html>')):
            hit = ts.check('docs.acme.com')
        self.assertTrue(hit.get('unverified'))   # seen, but explicitly not a finding

    def test_no_cname_no_finding(self):
        with mock.patch.object(ts, 'cname_chain', return_value=[]):
            self.assertIsNone(ts.check('www.acme.com'))

    def test_cname_to_unrelated_host_is_ignored(self):
        with mock.patch.object(ts, 'cname_chain', return_value=['lb.internal.acme.net']):
            self.assertIsNone(ts.check('api.acme.com'))


class ScanTests(unittest.TestCase):
    def test_scan_counts_and_throttles(self):
        with mock.patch.object(ts, 'subdomains', return_value=['a.acme.com', 'b.acme.com']), \
             mock.patch.object(ts, 'check', side_effect=[{'host': 'a.acme.com'}, None]), \
             mock.patch.object(ts, 'time') as fake_time:
            result = ts.scan('acme.com')
        self.assertEqual(result['checked'], 2)
        self.assertEqual(len(result['candidates']), 1)
        self.assertGreater(ts.THROTTLE_S, 0)
        self.assertEqual(fake_time.sleep.call_args_list, [mock.call(ts.THROTTLE_S)] * 2)
