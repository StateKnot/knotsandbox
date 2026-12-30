#!/usr/bin/env python3
"""Inspect or invite one standalone Keycloak user. No product membership or grants."""
import argparse
import json
from pathlib import Path
import re
import sys
from urllib.request import Request
from uuid import UUID

from identity import exact, private_file, require, validate
from verify import Admin, verify

ACTIONS = ('VERIFY_EMAIL', 'UPDATE_PROFILE', 'UPDATE_PASSWORD', 'CONFIGURE_TOTP')


def recipient(person):
    exact(person, ['username', 'email'], 'invite')
    name, email = person['username'], person['email']
    require(isinstance(name, str) and re.fullmatch(r'[a-z0-9][a-z0-9_.-]{2,63}', name)
            and not name.startswith('service-account-'), 'invalid human username')
    require(isinstance(email, str) and len(email) <= 254 and email.count('@') == 1,
            'one lowercase address required')
    local, domain = email.split('@')
    require(re.fullmatch(r'[a-z0-9_+-]+(\.[a-z0-9_+-]+)*', local) and len(local) <= 64
            and '.' in domain and all(re.fullmatch(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?', part)
                                      for part in domain.split('.')), 'invalid invite address')


def subject(value):
    require(isinstance(value, str) and str(UUID(value)) == value and UUID(value).int,
            'unexpected user identifier')
    return value


def create(admin, path, person):
    # Bind the mail request to the ID from this exact 201, never to a name search.
    data = dict(person, enabled=True, emailVerified=False, requiredActions=list(ACTIONS))
    req = Request(admin.base + path, data=json.dumps(data).encode(), method='POST',
                  headers={'Authorization': f'Bearer {admin.token}', 'Content-Type': 'application/json'})
    with admin.opener.open(req, timeout=10) as result:
        location = result.headers.get('Location', '')
        prefix = admin.base + path + '/'
        require(result.status == 201 and location.startswith(prefix), 'creation not confirmed')
        return subject(location[len(prefix):])


def run(admin, settings, person, mode):
    require(mode in ('issue', 'inspect') and settings.get('mode') == 'standalone',
            'only standalone identity is managed')
    recipient(person)
    require(admin.base == settings['admin_url'] and settings['realm'] != 'master',
            'application realm and private origin required')
    verify(admin, settings)
    prefix = '/admin/realms/' + settings['realm']
    flows = admin.call(prefix + '/authentication/required-actions')
    for name in ACTIONS:
        matches = [a for a in flows if a.get('alias') == name]
        require(len(matches) == 1 and matches[0].get('providerId') == name
                and matches[0].get('enabled') is True
                and (name not in ('VERIFY_EMAIL', 'CONFIGURE_TOTP')
                     or matches[0].get('defaultAction') is True), 'required action drift')
    users = prefix + '/users'
    matches = admin.call(users + '?exact=true&max=2&username=' + person['username'])
    require(isinstance(matches, list) and len(matches) <= 1, 'ambiguous identity')
    if mode == 'issue':
        require(not matches, 'existing identities cannot be invited')
        uid = create(admin, users, person)
    elif not matches:
        return {'status': 'ABSENT'}
    else:
        uid = subject(matches[0]['id'])
    path = users + '/' + uid
    actual = admin.call(path)
    require(actual['id'] == uid and all(actual.get(k) == v for k, v in person.items())
            and not actual.get('serviceAccountClientId') and not actual.get('federationLink')
            and not actual.get('federatedIdentities'), 'identity mismatch')
    actions = actual['requiredActions']
    require(isinstance(actions, list), 'missing action state')
    if mode == 'issue':
        require(actual.get('enabled') is True and actual.get('emailVerified') is False
                and actual.get('totp') is False and sorted(actions) == sorted(ACTIONS),
                'unexpected new user state')
        admin.call(path + '/execute-actions-email?lifespan=900', 'PUT', list(ACTIONS))
        status = 'EMAIL_REQUEST_ACCEPTED'
    elif actual.get('enabled') is not True:
        status = 'DISABLED'
    elif actual.get('emailVerified') is True and actual.get('totp') is True and not actions:
        status = 'ENROLLED'
    else:
        status = 'PENDING'
    return {'subject': uid, 'status': status}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('inspect', 'issue'))
    parser.add_argument('--settings', required=True)
    parser.add_argument('--admin-token-file', required=True)
    parser.add_argument('--person-file', required=True)
    parser.add_argument('--execute', action='store_true', help='required only for issue')
    args = parser.parse_args()
    if args.execute != (args.mode == 'issue'):
        parser.error('issue requires --execute, inspect is read-only')
    try:
        settings = validate(json.loads(Path(args.settings).read_text()))
        require(settings['mode'] == 'standalone', 'external identities are managed upstream')
        person = json.loads(private_file(args.person_file))
        recipient(person)
        token = private_file(args.admin_token_file).decode().strip()
        require(re.fullmatch(r'[A-Za-z0-9._~-]{1,16384}', token), 'invalid admin token')
        admin = Admin(settings['admin_url'], token, settings['proxy_ca_file'])
        print(json.dumps(run(admin, settings, person, args.mode)))
    except Exception:
        # Never echo PII, HTTP payloads, credentials or links, even on parse errors.
        message = ('Invitation not confirmed. Inspect before any further action. Do not resend.'
                   if args.execute else 'Inspection failed. Verify standalone settings and identity.')
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
