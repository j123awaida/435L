"""Sprint II enhancement: multi-factor authentication for Service 1 (Hasan Nasrallah).

Time-based one-time passwords (TOTP, RFC 6238) with the standard parameters every
authenticator app uses: HMAC-SHA1, 30-second steps, 6 digits. Implemented with the standard
library only, so no extra dependency enters the image.

* Enrollment: an authenticated user requests a secret (returned once, with an otpauth:// URI
  for a QR code) and proves possession by activating it with a valid code.
* Login: once MFA is active for an account, a password alone is not enough; the login body
  must carry a current 6-digit code.
* Step-up for sensitive operations: deleting users and changing roles require a fresh code in
  the X-MFA-Code header from an administrator who has MFA enabled. MFA_REQUIRED_ROLES
  (for example "admin") forces those roles to enroll before such operations.

A code is accepted for the current step and one step either side (clock drift of up to 30 s),
and the last accepted step is stored so the same code cannot be replayed.
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
DRIFT_STEPS = 1
ISSUER = 'Security Incident Response'


def new_secret():
    """160 random bits, base32 encoded without padding (what authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')


def _key(secret):
    return base64.b32decode(secret + '=' * (-len(secret) % 8), casefold=True)


def code_at(secret, step):
    digest = hmac.new(_key(secret), struct.pack('>Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** DIGITS).zfill(DIGITS)


def current_step(at=None):
    return int((time.time() if at is None else at) // STEP_SECONDS)


def matching_step(secret, code, at=None, last_used_step=None):
    """Return the time step a code belongs to, or None when it is invalid or already used."""
    if not code or not code.isdigit() or len(code) != DIGITS:
        return None
    now_step = current_step(at)
    for step in range(now_step - DRIFT_STEPS, now_step + DRIFT_STEPS + 1):
        if hmac.compare_digest(code_at(secret, step), code):
            if last_used_step is not None and step <= last_used_step:
                return None  # replay of a code that was already accepted
            return step
    return None


def provisioning_uri(secret, username):
    label = quote(f'{ISSUER}:{username}')
    return f'otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&digits={DIGITS}&period={STEP_SECONDS}'


def required_roles():
    return {role.strip() for role in os.getenv('MFA_REQUIRED_ROLES', '').split(',') if role.strip()}
