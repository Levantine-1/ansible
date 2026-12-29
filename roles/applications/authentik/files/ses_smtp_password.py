#!/usr/bin/env python3
"""Turn an IAM secret access key into an Amazon SES SMTP password.

AWS's documented derivation (SigV4 over a fixed date and message). Reads
the secret key from stdin, so it never appears in a process listing;
prints the SMTP password.

Usage: ses_smtp_password.py <region>   (secret key on stdin)
"""
import base64
import hashlib
import hmac
import sys

DATE = "11111111"
SERVICE = "ses"
MESSAGE = "SendRawEmail"
TERMINAL = "aws4_request"
VERSION = 0x04


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def smtp_password(secret_key: str, region: str) -> str:
    signature = _sign(("AWS4" + secret_key).encode("utf-8"), DATE)
    for part in (region, SERVICE, TERMINAL, MESSAGE):
        signature = _sign(signature, part)
    return base64.b64encode(bytes([VERSION]) + signature).decode("utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(smtp_password(sys.stdin.read().strip(), sys.argv[1]))
