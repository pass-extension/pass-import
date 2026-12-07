# pass import - Passwords importer swiss army knife
# Copyright (C) 2017-2024 Alexandre PUJOL <alexandre@pujol.io>.
#

import hashlib

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

try:
    from zxcvbn_rs_py import zxcvbn
    ZXCVBN = True
except ImportError:
    ZXCVBN = False

import pass_import


class PwnedAPI:
    """Simple wrapper for https://haveibeenpwned.com API."""

    def __init__(self):
        self.headers = {
            'user-agent': f"{pass_import.__title__}/{pass_import.__version__}",
            'Add-Padding': 'true',
        }
        retry = Retry(total=5, backoff_factor=1,
                      status_forcelist=[429, 500, 502, 503, 504])
        self.session = requests.Session()
        self.session.mount('https://', HTTPAdapter(max_retries=retry))

    def password_range(self, prefix: str) -> tuple[list[str], list[int]]:
        """Query the haveibeenpwned api to retrieve the bucket ``prefix``.

        :raise requests.RequestException: If the API cannot be reached.
        """
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        res = self.session.get(url, headers=self.headers, verify=True,
                               timeout=10)
        res.raise_for_status()

        hashes = []
        counts = []
        for item in res.text.split('\r\n'):
            partialhash, count = item.split(':')
            if count == '0':  # Padding entry
                continue
            hashes.append(prefix + partialhash)
            counts.append(int(count))
        return (hashes, counts)


class Audit:
    """Audit passwords for vulnerabilities.

    Also used by pass-audit, see https://github.com/pass-extension/pass-audit

    :param list[dict] data: The list of password entries to audit
        Each password entry is a dictionary.

    The report lists ``(entry, count)`` for breached passwords,
    ``(entry, details)`` for weak passwords, lists of entries sharing the
    same password for duplicated passwords, and entries too long for zxcvbn.

    """

    def __init__(self, data):
        self.data = data
        self.breached = []
        self.weak = []
        self.duplicated = []
        self.skipped = []

    @property
    def report(self):
        """Get audit result."""
        return {
            'breached': self.breached,
            'weak': self.weak,
            'duplicated': self.duplicated,
            'skipped': self.skipped,
        }

    def password(self):
        """K-anonimity password breach detection on haveibeenpwned.com."""
        # Generate the list of hashes and prefixes to query.
        data = []
        api = PwnedAPI()
        buckets = {}
        for entry in self.data:
            if entry.get('password', '') == '':
                continue
            password = entry['password'].encode("utf8")
            phash = hashlib.sha1(password).hexdigest().upper()  # nosec
            prefix = phash[0:5]
            data.append((entry, phash, prefix))
            if prefix not in buckets:
                buckets[prefix] = api.password_range(prefix)

        # Compare the data and return the breached passwords.
        for entry, phash, prefix in data:
            if phash in buckets[prefix][0]:
                index = buckets[prefix][0].index(phash)
                count = buckets[prefix][1][index]
                self.breached.append((entry, count))

    def zxcvbn(self):
        """Password strength estimation using zxcvbn, if installed."""
        if not ZXCVBN:
            return
        for entry in self.data:
            if entry.get('password', '') == '':
                continue
            password = entry['password']
            if len(password) > 72:
                self.skipped.append(entry)
                continue
            user_input = [str(value) for value in entry.values()
                          if value != password]
            results = zxcvbn(password, user_inputs=user_input)
            if int(results.score) <= 2:
                feedback = results.feedback
                self.weak.append((entry, {
                    'score': int(results.score),
                    'guesses': results.guesses,
                    'warning': str(feedback.warning or '') if feedback else '',
                }))

    def duplicates(self):
        """Check for duplicated passwords."""
        seen = {}
        for entry in self.data:
            if entry.get('password', '') == '':
                continue
            password = entry['password']
            if password in seen:
                seen[password].append(entry)
            else:
                seen[password] = [entry]

        for entries in seen.values():
            if len(entries) > 1:
                self.duplicated.append(entries)
