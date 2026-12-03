"""Print the current 6-digit TOTP code for a secret (Sprint II MFA demonstrations, Service 1).

    python -m scripts.sprint2.totp <base32 secret> [step offset]

Use it to fill the Postman "otp" / X-MFA-Code values while demonstrating multi-factor
authentication; an authenticator app shows the same codes. Offset 1 gives the next code.
"""
import sys
from app import mfa

if __name__ == '__main__':
    offset = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    print(mfa.code_at(sys.argv[1], mfa.current_step() + offset))
