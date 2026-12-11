"""Tests for the CORS and OAuth-redirect exposure checks.

Both are claim-generating checks, so the important assertions are the negative ones: a permissive
header that does not allow credentials is not a finding, and an authorize endpoint that rejects a
foreign redirect_uri is the healthy case.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import exposure_checks as ec


def reply(status=200, headers=None, body=''):
    return (status, headers or {}, body)


class CorsTests(unittest.TestCase):
    def test_reflected_origin_with_credentials_is_a_candidate(self):
        with mock.patch.object(ec, '_request', return_value=reply(
                200, {'Access-Control-Allow-Origin': ec.EVIL,
                      'Access-Control-Allow-Credentials': 'true'})):
            hit = ec.cors_check('https://api.acme.com/')
        self.assertEqual(hit['kind'], 'cors-credentials')

    def test_reflected_origin_without_credentials_is_only_unverified(self):
        with mock.patch.object(ec, '_request', return_value=reply(
                200, {'Access-Control-Allow-Origin': ec.EVIL})):
            hit = ec.cors_check('https://api.acme.com/')
        self.assertTrue(hit.get('unverified'))

    def test_static_allow_origin_is_not_a_finding(self):
        with mock.patch.object(ec, '_request', return_value=reply(
                200, {'Access-Control-Allow-Origin': 'https://www.acme.com',
                      'Access-Control-Allow-Credentials': 'true'})):
            self.assertIsNone(ec.cors_check('https://api.acme.com/'))

    def test_dead_host_is_not_a_finding(self):
        with mock.patch.object(ec, '_request', return_value=reply(0)):
            self.assertIsNone(ec.cors_check('https://dead.acme.com/'))


class OauthTests(unittest.TestCase):
    def test_redirect_to_foreign_uri_is_a_candidate(self):
        with mock.patch.object(ec, '_request', return_value=reply(
                302, {'Location': f'{ec.EVIL}/cb'})):
            hit = ec.oauth_check('https://app.acme.com')
        self.assertEqual(hit['kind'], 'oauth-redirect-uri')

    def test_rejection_of_foreign_uri_is_healthy(self):
        with mock.patch.object(ec, '_request', return_value=reply(
                400, {}, '<p>Invalid redirect_uri</p>')):
            self.assertIsNone(ec.oauth_check('https://app.acme.com'))

    def test_no_authorize_endpoint_is_healthy(self):
        with mock.patch.object(ec, '_request', return_value=reply(404, {}, 'not found')):
            self.assertIsNone(ec.oauth_check('https://app.acme.com'))
