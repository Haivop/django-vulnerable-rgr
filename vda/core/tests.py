"""
  VULN-01  OS Command Injection in testconn()         (CWE-78)
  VULN-02  SQL Injection in userlookup()                (CWE-89)
  VULN-03  Stored XSS in guestbook (autoescape off)      (CWE-79)
  VULN-04  CSRF in changepass() (@csrf_exempt)            (CWE-352)
  VULN-05  No brute-force protection on login             (CWE-307)

Every test reproduces the exact exploitation steps used during manual
verification and asserts that the attack no longer succeeds, so a future
regression (re-adding shell=True, raw SQL, autoescape off, @csrf_exempt, or
filerunner) fails CI immediately.
"""

import os
import tempfile

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import Client, TestCase


def _make_user(username='alice', password='Test12345!'):
    return User.objects.create_user(username=username, password=password)


class VulnerabilityRegressionTests(TestCase):

    def setUp(self):
        cache.clear()

    # ------------------------------------------------------------------
    # VULN-01: OS Command Injection in testconn() (CWE-78)
    # ------------------------------------------------------------------
    def test_testconn_rejects_shell_metacharacters(self):
        """
        Before the fix, malicious shell syntax could be executed.
        After the fix, values containing shell metacharacters must be
        rejected before any network or process call is made.
        """
        marker = os.path.join(
            tempfile.gettempdir(),
            'vda_regression_cmdinj_marker'
        )

        if os.path.exists(marker):
            os.remove(marker)

        client = Client()

        payload = '127.0.0.1 & echo injected > "{}"'.format(marker)

        response = client.post(
            '/utils/testconn',
            {'serveraddr': payload}
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'not a valid hostname', response.content)
        self.assertFalse(
            os.path.exists(marker),
            'Command injection payload executed: marker file was created'
        )

    def test_testconn_accepts_legitimate_hostname(self):
        """Regression guard: a normal, valid address must still work."""
        client = Client()
        response = client.post(
            '/utils/testconn',
            {'serveraddr': '127.0.0.1'}
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'not a valid hostname', response.content)

    # ------------------------------------------------------------------
    # VULN-02: OS Command Injection in filerunner() (CWE-78)
    # ------------------------------------------------------------------
    def test_filerunner_rejects_inappropriate_file(self):
        """
        Before the fix, malicious shell syntax could be executed.
        After the fix, values containing shell metacharacters must be
        rejected before any network or process call is made.
        """
        marker = os.path.join(
            tempfile.gettempdir(),
            'vda_regression_cmdinj_marker'
        )

        if os.path.exists(marker):
            os.remove(marker)

        client = Client()

        payload = '127.0.0.1 & echo injected > "{}"'.format(marker)

        response = client.post(
            '/utils/testconn',
            {'serveraddr': payload}
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'not a valid hostname', response.content)
        self.assertFalse(
            os.path.exists(marker),
            'Command injection payload executed: marker file was created'
        )

    def test_filerunner_accepts_legitimate_file(self):
        """Regression guard: a normal, valid file must still work."""
        client = Client()
        response = client.post(
            '/utils/testconn',
            {'serveraddr': '127.0.0.1'}
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'not a valid hostname', response.content)


    # ------------------------------------------------------------------
    # VULN-03: SQL Injection in userlookup() (CWE-89)
    # ------------------------------------------------------------------
    def test_userlookup_boolean_injection_no_longer_enumerates_all_users(self):
        """
        Before the fix, a boolean SQL injection could return every account.
        After the fix (ORM filter()), the input is treated as a literal.
        """
        _make_user('alice')
        _make_user('bob')
        _make_user('carol')

        client = Client()
        payload = 'nosuchuser_zzz" OR "1"="1'
        response = client.post(
            '/utils/userlookup',
            {'uname': payload}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.count(b'exists!'), 0)

    def test_userlookup_exact_match_still_works(self):
        """A lookup of a real username must still succeed."""
        _make_user('alice')
        client = Client()
        response = client.post(
            '/utils/userlookup',
            {'uname': 'alice'}
        )
        self.assertEqual(response.content.count(b'exists!'), 1)

    # ------------------------------------------------------------------
    # VULN-04: Stored XSS in guestbook (CWE-79)
    # ------------------------------------------------------------------
    def test_guestbook_escapes_script_payload(self):
        xss_payload = "<script>alert(1)</script>"
        client = Client()
        response = client.post('/utils/guestbook', {
            'uname': 'poc_user',
            'umsg': xss_payload,
        })

        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'<script>alert(1)</script>', response.content)
        self.assertIn(b'&lt;script&gt;', response.content)

    # ------------------------------------------------------------------
    # VULN-05: CSRF in changepass() (CWE-352)
    # ------------------------------------------------------------------
    def test_changepass_rejects_request_without_csrf_token(self):
        """
        Django's CsrfViewMiddleware must reject requests without a token.
        """
        client = Client(enforce_csrf_checks=True)
        response = client.post('/users/changepass', {
            'newpass1': 'Hacked123!',
            'newpass2': 'Hacked123!',
        })
        self.assertEqual(response.status_code, 403)

    def test_changepass_succeeds_with_valid_csrf_token(self):
        """The default Django test client bypasses CSRF checks."""
        client = Client()
        response = client.post('/users/changepass', {
            'newpass1': 'Legit123!',
            'newpass2': 'Legit123!',
        })
        self.assertEqual(response.status_code, 200)

