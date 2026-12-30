"""The operator may only invite a newly created standalone user."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import identity
import invite


class InvitationTests(unittest.TestCase):
    def setUp(self):
        self.settings = json.loads((identity.ROOT / 'settings.example.json').read_text())
        self.settings['proxy']['image'] = 'docker.io/library/haproxy:3.2.25-alpine@sha256:' + 'a' * 64
        self.person = {'username': 'onboarding-user', 'email': 'owner@example.invalid'}
        self.admin = MagicMock(base=self.settings['admin_url'])
        self.uid = str(uuid.uuid4())
        self.users = '/admin/realms/' + self.settings['realm'] + '/users'
        self.user = dict(self.person, id=self.uid, enabled=True, emailVerified=False,
                         totp=False, requiredActions=list(invite.ACTIONS))
        self.flows = [dict(alias=a, providerId=a, enabled=True,
                           defaultAction=a in ('VERIFY_EMAIL', 'CONFIGURE_TOTP')) for a in invite.ACTIONS]
        self.created = self.admin.opener.open.return_value.__enter__.return_value
        self.created.status = 201
        self.created.headers = {'Location': self.admin.base + self.users + '/' + self.uid}
        guard = patch.object(invite, 'verify')
        guard.start()
        self.addCleanup(guard.stop)

    def run_invite(self, mode='issue'):
        return invite.run(self.admin, self.settings, self.person, mode)

    def test_issue_binds_new_id_without_grants_or_password(self):
        self.admin.call.side_effect = [self.flows, [], self.user, None]
        receipt = self.run_invite()
        self.assertEqual(receipt['status'], 'EMAIL_REQUEST_ACCEPTED')
        self.assertEqual(receipt['subject'], self.uid)
        self.assertNotIn(self.person['email'], json.dumps(receipt))
        req = self.admin.opener.open.call_args[0][0]
        self.assertEqual(req.full_url, self.admin.base + self.users)
        self.assertEqual(req.get_method(), 'POST')
        self.assertEqual(json.loads(req.data), dict(self.person, enabled=True, emailVerified=False,
                                                   requiredActions=list(invite.ACTIONS)))
        self.assertEqual(self.admin.call.call_args[0], (
            self.users + '/' + self.uid + '/execute-actions-email?lifespan=900', 'PUT', list(invite.ACTIONS)))
        self.assertEqual(self.admin.call.call_count, 4)

    def test_external_and_unexpected_input_never_contact_identity_service(self):
        original = self.settings
        self.settings = json.loads((identity.ROOT / 'external.example.json').read_text())
        with self.assertRaises(ValueError):
            self.run_invite()
        self.settings = original
        for change in [dict(username='service-account-api'), dict(email='bad@invalid\nBcc:a@b'),
                       dict(username='../admin'), dict(email='local@x..org'), dict(roles=['admin'])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                invite.run(self.admin, self.settings, dict(self.person, **change), 'issue')
        self.assertFalse(self.admin.mock_calls)

    def test_no_existing_user_reset_or_broker_link(self):
        self.admin.call.side_effect = [self.flows, [self.user]]
        with self.assertRaises(ValueError):
            self.run_invite()
        self.admin.opener.open.assert_not_called()
        self.assertEqual(self.admin.call.call_count, 2)

    def test_disabled_or_non_default_mfa_blocks_creation(self):
        self.admin.call.return_value = [dict(a, defaultAction=False) for a in self.flows]
        with self.assertRaises(ValueError):
            self.run_invite()
        self.admin.opener.open.assert_not_called()

    def test_location_must_match_the_private_application_realm(self):
        self.admin.call.side_effect = [self.flows, []]
        self.created.headers = {'Location': self.admin.base + '/admin/realms/master/users/' + self.uid}
        with self.assertRaises(ValueError):
            self.run_invite()
        self.assertEqual(self.admin.call.call_count, 2)

    def test_new_user_must_match_exact_identity_before_mail(self):
        for change in [dict(email='other@example.invalid'), dict(id=str(uuid.uuid4())),
                       dict(enabled=False), dict(totp=True), dict(emailVerified=True),
                       dict(requiredActions=[]), dict(serviceAccountClientId='machine')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.admin.call.side_effect = [self.flows, [], dict(self.user, **change)]
                self.run_invite()
        self.assertEqual(self.admin.call.call_count, 21)

    def test_mail_timeout_is_unknown_and_is_not_retried(self):
        self.admin.call.side_effect = [self.flows, [], self.user, TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.run_invite()
        self.assertEqual(self.admin.call.call_count, 4)
        self.assertEqual(self.admin.opener.open.call_count, 1)

    def test_status_never_sends_or_assumes_mfa_from_missing_actions(self):
        for change, expected in [({}, 'PENDING'), (dict(requiredActions=[]), 'PENDING'),
                (dict(requiredActions=[], emailVerified=True, totp=True), 'ENROLLED'),
                (dict(enabled=False), 'DISABLED')]:
            self.admin.call.side_effect = [self.flows, [self.user], dict(self.user, **change)]
            self.assertEqual(self.run_invite('inspect')['status'], expected)
        self.admin.opener.open.assert_not_called()
        self.assertEqual(self.admin.call.call_count, 12)
